#!/usr/bin/env python3
"""Verify owned PDF fixtures in an explicit isolated Linux PHP/qpdf image."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--package-tests', action='store_true')
    parser.add_argument('--composer', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    docker = ['docker', '--context', args.context]

    def command(parts, timeout=15, check=True):
        return subprocess.run(parts, cwd=root, text=True, capture_output=True,
                              timeout=timeout, check=check)

    identifier = command(docker + ['run', '--rm', '-d', '--network', 'none', '--cpus', '1',
                                 '--memory', '512m', '--pids-limit', '32', args.image, 'sleep', '180']).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix='shield-pdf-', dir='/tmp') as directory:
            directory = Path(directory)
            manifest = json.loads(command(docker + ['exec', identifier, 'cat', '/opt/shield-qpdf/build.json']).stdout)
            assert manifest['base_commit'] == '4eba95899886e851cc41d76886483b347612f2a8'
            assert set(manifest['patches']) == {'1894bd5a3e12aafe1624d92b5eff9ad1ca6024ee', '42e2c965d7d66220ae9d81c79acff5475f57baf3'}
            assert len(manifest['regressions']) == 3
            binary = '/opt/shield-qpdf/bin/qpdf'
            digest = manifest['binary_sha256']
            command(docker + ['cp', str(root / 'resources/pdf-worker.php'), identifier + ':/tmp/pdf-worker.php'])
            # Probe the real kernel limits inherited through pcntl_exec, without
            # pretending this probe is an actual PDF parser or scan verdict.
            probe = directory / 'limit-probe.php'
            probe.write_text('#!/usr/local/bin/php\n<?php echo json_encode([posix_getrlimit(), getenv("APP_KEY"), getenv("LC_ALL")]);')
            probe.chmod(0o755)
            command(docker + ['cp', str(probe), identifier + ':/tmp/limit-probe.php'])
            limits = json.loads(command(docker + ['exec', identifier, 'php', '-n', '-d', 'extension=pcntl', '/tmp/pdf-worker.php',
                                                   '/tmp/limit-probe.php', '', hashlib.sha256(probe.read_bytes()).hexdigest(), 'version']).stdout)
            for key, expected in [('soft totalmem', 268435456), ('soft cpu', 2),
                                  ('soft core', 0), ('soft filesize', 0), ('soft openfiles', 32)]:
                assert limits[0][key] == expected, (key, limits[0])
            assert limits[1] is False and limits[2] == 'C'
            generate = '''require "vendor/autoload.php";
                use DevpuraShalin\\Security\\Tests\\Fixtures\\PdfDocument;
                file_put_contents($argv[1]."/clean.pdf", PdfDocument::bytes());
                file_put_contents($argv[1]."/active.pdf", PdfDocument::bytes("/OpenAction 5 0 R", "", ["<< /S /Java#53cript /J#53 (controlled fixture) >>"]));
                file_put_contents($argv[1]."/bounded.pdf", PdfDocument::bytes("", str_repeat("q Q ", 10000)));
                file_put_contents($argv[1]."/broken.pdf", "%PDF-1.7\\ncontrolled invalid fixture");'''
            command(['php', '-r', generate, str(directory)])
            for name in ['clean', 'active', 'bounded', 'broken']:
                command(docker + ['cp', str(directory / (name + '.pdf')), identifier + ':/tmp/' + name + '.pdf'])
            refused = command(docker + ['exec', identifier, 'php', '-n', '-d', 'extension=pcntl',
                                        '/tmp/pdf-worker.php', binary, '/tmp/clean.pdf', '0' * 64, 'json'], check=False)
            assert refused.returncode == 70 and refused.stdout == '' and refused.stderr == ''
            command(docker + ['exec', identifier, 'qpdf', '--object-streams=generate', '--stream-data=compress',
                              '/tmp/active.pdf', '/tmp/compressed-active.pdf'])
            command(docker + ['exec', identifier, 'qpdf', '--stream-data=compress', '/tmp/bounded.pdf', '/tmp/compressed-bounded.pdf'])
            command(docker + ['exec', identifier, 'qpdf', '--encrypt', '', 'owned-fixture-password', '256', '--',
                              '/tmp/clean.pdf', '/tmp/encrypted.pdf'])
            policy = '''require "vendor/autoload.php";
                $document = json_decode(file_get_contents($argv[1]), true, 40, JSON_THROW_ON_ERROR);
                $valid = (new DevpuraShalin\\Security\\Files\\PdfStructurePolicy)->valid($document, 1000, 100, (int) $argv[2], 8000000);
                echo $valid ? "valid" : "invalid";'''
            results = {}
            for name, expected, budget in [('clean', 'valid', 524288), ('compressed-active', 'invalid', 524288),
                                           ('compressed-bounded', 'invalid', 100), ('encrypted', 'invalid', 524288)]:
                native = command(docker + ['exec', identifier, 'php', '-n', '-d', 'extension=pcntl', '/tmp/pdf-worker.php',
                                          binary, '/tmp/' + name + '.pdf', digest, 'json'])
                assert native.stderr == '', (name, native.stderr)
                output = directory / (name + '.json')
                output.write_text(native.stdout)
                result = command(['php', '-r', policy, str(output), str(budget)]).stdout
                assert result == expected, (name, result)
                results[name] = result
            broken = command(docker + ['exec', identifier, 'php', '-n', '-d', 'extension=pcntl', '/tmp/pdf-worker.php',
                                       binary, '/tmp/broken.pdf', digest, 'check'], check=False)
            assert broken.returncode == 2, broken.returncode
            results['broken'] = 'native parser refused malformed syntax'
            results['wrong_binary_digest'] = 'refused by fixed launcher'
            results['inherited_limits'] = limits[0]
            results['build'] = manifest
            results['php'] = command(docker + ['exec', identifier, 'php', '-r', 'echo PHP_VERSION;']).stdout
            results['qpdf'] = command(docker + ['exec', identifier, 'qpdf', '--version']).stdout.strip()
            artifacts = root / 'artifacts'
            artifacts.mkdir(exist_ok=True)
            if args.package_tests:
                composer = args.composer or Path(shutil.which('composer') or '/nonexistent-composer')
                if not composer.is_file():
                    raise RuntimeError('An actual Composer PHAR is required for platform verification.')
                snapshot = directory / 'package.tar'
                def selected(member):
                    parts = Path(member.name).parts
                    if member.issym() or member.islnk() or any(part in ['.git', 'node_modules'] for part in parts):
                        return None
                    if Path(member.name).name.startswith('.env') or Path(member.name).suffix in ['.log', '.sqlite']:
                        return None
                    if '/bootstrap/cache/' in member.name:
                        return None
                    return member
                with tarfile.open(snapshot, 'w') as archive:
                    for name in ['src', 'tests', 'resources', 'config', 'database', 'routes', 'vendor',
                                 'composer.json', 'composer.lock', 'phpunit.xml', 'testbench.yaml']:
                        if (root / name).exists():
                            archive.add(root / name, arcname='shield/' + name, filter=selected)
                    archive.add(composer.resolve(), arcname='shield/composer.phar')
                with snapshot.open('rb') as payload:
                    subprocess.run(docker + ['cp', '-', identifier + ':/tmp'], stdin=payload,
                                   cwd=root, check=True, stdout=subprocess.DEVNULL)
                base = docker + ['exec', '-w', '/tmp/shield', '-e', 'SHIELD_PDF_REQUIRED=1',
                                 '-e', 'SECURITY_PDF_BINARY=' + binary,
                                 '-e', 'SECURITY_PDF_BINARY_SHA256=' + digest, identifier]
                branch = command(['git', 'branch', '--show-current']).stdout.strip()
                if branch:
                    # The copied snapshot has no .git; retain its actual source
                    # branch metadata rather than Composer's 1.0.0 fallback.
                    base[-1:-1] = ['-e', 'COMPOSER_ROOT_VERSION=dev-' + branch]
                platform = command(base + ['php', 'composer.phar', 'check-platform-reqs'], timeout=30, check=False)
                (artifacts / 'pdf-package-platform.log').write_text(platform.stdout + platform.stderr)
                if platform.returncode != 0:
                    raise RuntimeError('Actual Linux package platform requirements failed; see pdf-package-platform.log.')
                tests = command(base + ['php', 'vendor/bin/phpunit', 'tests/Security/PdfPolicyTest.php',
                                        'tests/Security/PdfPipelineTest.php', 'tests/Security/PdfTransportFailureTest.php',
                                        'tests/Security/QuarantineStoreTest.php', '--fail-on-skipped',
                                        '--log-junit', '/tmp/pdf-native-junit.xml'], timeout=60, check=False)
                (artifacts / 'pdf-package-tests.log').write_text(tests.stdout + tests.stderr)
                command(docker + ['cp', identifier + ':/tmp/pdf-native-junit.xml', str(artifacts / 'pdf-native-junit.xml')], check=False)
                if tests.returncode != 0:
                    raise RuntimeError('Actual Laravel/native PDF tests failed; see pdf-package-tests.log.')
                results['package_platform_requirements'] = 'passed without ignored requirements'
                results['package_native_tests'] = 'passed; see pdf-package-tests.log and pdf-native-junit.xml'
            (artifacts / 'pdf-native-runtime.json').write_text(json.dumps(results, indent=2) + '\n')
            print(json.dumps(results, indent=2))
    finally:
        subprocess.run(docker + ['rm', '-f', identifier], stdout=subprocess.DEVNULL, check=False)


if __name__ == '__main__':
    main()
