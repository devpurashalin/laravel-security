#!/usr/bin/env python3
"""Build qpdf 12.4.2 with the two maintainer-documented security backports.

Linux only. Requires git, cmake, a C++20 compiler, zlib and JPEG development
headers. Installs only into a new explicit prefix; never replaces system qpdf.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys

BASE = '4eba95899886e851cc41d76886483b347612f2a8'
PATCHES = {
    '1894bd5a3e12aafe1624d92b5eff9ad1ca6024ee': 'libqpdf/QPDF_linearization.cc',
    '42e2c965d7d66220ae9d81c79acff5475f57baf3': 'libqpdf/Pl_PNGFilter.cc',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=2, choices=[1, 2])
    args = parser.parse_args()
    if sys.platform != 'linux' or not args.prefix.is_absolute() or not args.work.is_absolute():
        raise RuntimeError('A Linux build and absolute private paths are required.')
    if args.prefix.exists() or args.work.exists():
        raise RuntimeError('Refusing to modify an existing prefix or source directory.')
    args.prefix.mkdir(parents=True, mode=0o700)
    args.work.mkdir(parents=True, mode=0o700)
    source = args.work / 'source'
    build = args.work / 'build'
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')

    def run(command, capture=False, **kwargs):
        return subprocess.run(command, env=env, text=True, check=True,
                              stdout=subprocess.PIPE if capture else None, **kwargs)

    def git(*arguments, capture=False):
        return run(['git', '-c', 'credential.helper=', '-c', 'core.hooksPath=/dev/null',
                    '-C', str(source), *arguments], capture=capture)

    run(['git', '-c', 'init.defaultBranch=shield-native', 'init', str(source)])
    git('remote', 'add', 'origin', 'https://github.com/qpdf/qpdf.git')
    git('fetch', '--no-tags', '--depth=2', 'origin', BASE, *PATCHES)
    git('checkout', '--detach', BASE)
    applied = {}
    for commit, filename in PATCHES.items():
        patch = git('diff', commit + '^', commit, '--', filename, capture=True).stdout
        if not patch:
            raise RuntimeError('Expected upstream security patch is empty.')
        patch_file = args.work / (commit + '.patch')
        patch_file.write_text(patch)
        git('apply', '--check', str(patch_file))
        git('apply', str(patch_file))
        applied[commit] = {'file': filename, 'patch_sha256': hashlib.sha256(patch.encode()).hexdigest()}
    run(['cmake', '-S', str(source), '-B', str(build), '-DCMAKE_BUILD_TYPE=Release',
         '-DBUILD_SHARED_LIBS=OFF', '-DBUILD_STATIC_LIBS=ON', '-DBUILD_DOC=OFF',
         '-DINSTALL_EXAMPLES=OFF', '-DUSE_IMPLICIT_CRYPTO=OFF', '-DREQUIRE_CRYPTO_NATIVE=ON',
         '-DDEFAULT_CRYPTO=native', '-DCMAKE_POSITION_INDEPENDENT_CODE=ON'])
    run(['cmake', '--build', str(build), '--target', 'qpdf', '--parallel', str(args.jobs)])
    binary = args.prefix / 'bin' / 'qpdf'
    binary.parent.mkdir(mode=0o700)
    shutil.copy2(build / 'qpdf' / 'qpdf', binary)
    binary.chmod(0o755)
    licenses = []
    for name in ['LICENSE.txt', 'LICENSE', 'COPYING', 'NOTICE', 'NOTICE.md', 'NOTICE.txt']:
        if (source / name).is_file():
            shutil.copy2(source / name, args.prefix / name)
            licenses.append(name)
    linkage = run(['ldd', str(binary)], capture=True).stdout
    if 'libqpdf' in linkage:
        raise RuntimeError('The parser core must be statically linked into the pinned executable.')

    def limits():
        for kind, value in [(resource.RLIMIT_AS, 268435456), (resource.RLIMIT_CPU, 2),
                            (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)]:
            resource.setrlimit(kind, (value, value))

    regressions = {}
    for commit, name, expected in [
        ('1894bd5a3e12aafe1624d92b5eff9ad1ca6024ee', 'linearization-nshared-total.pdf', 'shared object groups exceeds'),
        ('1894bd5a3e12aafe1624d92b5eff9ad1ca6024ee', 'linearization-page-nshared-objects.pdf', 'shared objects exceeds'),
        ('42e2c965d7d66220ae9d81c79acff5475f57baf3', 'issue-1688c.pdf', 'PNGFilter created with invalid columns value'),
    ]:
        blob = subprocess.check_output(['git', '-C', str(source), 'show', commit + ':qpdf/qtest/qpdf/' + name], env=env)
        if len(blob) > 1048576:
            raise RuntimeError('Upstream regression fixture exceeds its budget.')
        fixture = args.work / name
        fixture.write_bytes(blob)
        result = subprocess.run([str(binary), '--suppress-recovery', '--check', str(fixture)],
                                env={'LANG': 'C', 'LC_ALL': 'C'}, text=True, capture_output=True,
                                preexec_fn=limits, timeout=5)
        if result.returncode not in (2, 3) or expected not in result.stdout + result.stderr:
            raise RuntimeError('Upstream security regression failed: ' + name)
        regressions[name] = {'exit_code': result.returncode, 'expected_guard': expected}
    manifest = {'release': '12.4.2 with upstream security backports', 'base_commit': BASE, 'licenses': licenses,
                'patches': applied, 'regressions': regressions, 'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                'version': run([str(binary), '--version'], capture=True).stdout.strip(),
                'dynamic_dependencies': linkage.splitlines()}
    (args.prefix / 'build.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2), flush=True)


if __name__ == '__main__':
    main()
