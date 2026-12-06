#!/usr/bin/env python3
"""Disposable local integration fixtures; never changes the active Docker context.

Run with --context and explicit owned ClamAV endpoint/container. Requires native
redis-server and Docker PostgreSQL 16/MySQL 8.4 images. No host directories mount
into containers. Logs contain command labels, never generated credentials.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--clamav-endpoint', required=True)
    parser.add_argument('--clamav-container', required=True)
    parser.add_argument('--export-concurrency-only', action='store_true',
                        help='Diagnostic: run required export worker races on both SQL engines; full verification remains the default.')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    artifacts = root / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    env = dict(os.environ, DOCKER_CONTEXT=args.context,
               SHIELD_CLAMAV_ENDPOINT=args.clamav_endpoint,
               SHIELD_CLAMAV_CONTAINER=args.clamav_container,
               SHIELD_BENCHMARK='1', XDEBUG_MODE='coverage')
    docker = ['docker', '--context', args.context]
    containers = []
    redis = None

    def capture(command, child_env=None):
        return subprocess.check_output(command, env=child_env or env,
                                       cwd=root, text=True, stderr=subprocess.PIPE).strip()

    def check(label, command, child_env=None):
        print(label, flush=True)
        with (artifacts / ('local-' + label + '.log')).open('w') as log:
            subprocess.run(command, cwd=root, env=child_env or env,
                           stdout=log, stderr=subprocess.STDOUT, check=True)

    with tempfile.TemporaryDirectory(prefix='ss-', dir='/private/tmp') as temporary:
        socket = str(Path(temporary) / 'redis.sock')
        env['SHIELD_REDIS_SOCKET'] = socket
        try:
            with (artifacts / 'local-redis.log').open('w') as log:
                redis = subprocess.Popen(['redis-server', '--port', '0', '--unixsocket', socket,
                                          '--unixsocketperm', '700', '--save', '',
                                          '--appendonly', 'no', '--dir', temporary],
                                         stdout=log, stderr=subprocess.STDOUT)
            for _ in range(100):
                if Path(socket).exists():
                    break
                if redis.poll() is not None:
                    raise RuntimeError('Owned Redis fixture stopped during startup.')
                time.sleep(.1)
            else:
                raise RuntimeError('Owned Redis socket did not become ready.')
            metadata = {'redis': capture(['redis-server', '--version']), 'databases': {}}
            for driver, image, port in [('pgsql', 'postgres:16', 5432), ('mysql', 'mysql:8.4', 3306)]:
                password = secrets.token_hex(24)
                fixture_env = dict(env)
                if driver == 'pgsql':
                    variables = dict(POSTGRES_USER='shield', POSTGRES_PASSWORD=password,
                                     POSTGRES_DB='shield_test')
                else:
                    variables = dict(MYSQL_USER='shield', MYSQL_PASSWORD=password,
                                     MYSQL_DATABASE='shield_test', MYSQL_ROOT_PASSWORD=secrets.token_hex(24))
                fixture_env.update(variables)
                command = docker + ['run', '--rm', '-d', '--cpus', '1', '--memory', '1g',
                                    '--pids-limit', '256', '-p', f'127.0.0.1::{port}']
                for key in variables:
                    command += ['-e', key]
                identifier = capture(command + [image], fixture_env)
                containers.append(identifier)
                try:
                    endpoint = capture(docker + ['port', identifier, str(port) + '/tcp'])
                    database_env = dict(env, SHIELD_DB_DRIVER=driver, SHIELD_DB_HOST='127.0.0.1',
                                        SHIELD_DB_PORT=endpoint.rsplit(':', 1)[1],
                                        SHIELD_DB_DATABASE='shield_test', SHIELD_DB_USERNAME='shield',
                                        SHIELD_DB_PASSWORD=password)
                    readiness_env = dict(env, PGPASSWORD=password, MYSQL_PWD=password)
                    if driver == 'pgsql':
                        query = ['-e', 'PGPASSWORD', identifier, 'psql', '-h', '127.0.0.1', '-U',
                                 'shield', '-d', 'shield_test', '-Atc', 'SELECT version()']
                    else:
                        query = ['-e', 'MYSQL_PWD', identifier, 'mysql', '-h', '127.0.0.1', '-u',
                                 'shield', '-Nse', 'SELECT VERSION()']
                    for _ in range(120):
                        try:
                            version = capture(docker + ['exec'] + query, readiness_env)
                            break
                        except subprocess.CalledProcessError:
                            time.sleep(1)
                    else:
                        raise RuntimeError('Owned database did not become ready: ' + driver)
                    metadata['databases'][driver] = {'version': version, 'image': image,
                        'image_id': capture(docker + ['inspect', '--format', '{{.Image}}', identifier])}
                    (artifacts / 'local-fixtures.json').write_text(json.dumps(metadata, indent=2) + '\n')
                    if args.export_concurrency_only:
                        check(driver + '-export-concurrency', ['vendor/bin/phpunit', '--group',
                              'incident-export-concurrency', '--group', 'incident-concurrency', '--fail-on-skipped'], dict(database_env, XDEBUG_MODE='off'))
                    elif driver == 'pgsql':
                        check('full-coverage', ['vendor/bin/phpunit', '--coverage-clover=coverage/clover.xml',
                                               '--fail-on-skipped', '--log-junit', 'artifacts/local-full-junit.xml'], database_env)
                        check('coverage-gate', ['php', 'tests/coverage.php', 'coverage/clover.xml', '90'], database_env)
                    else:
                        check('mysql-regression', ['vendor/bin/phpunit', '--exclude-group', 'integration',
                                                  '--exclude-group', 'performance', '--fail-on-skipped',
                                                  '--log-junit', 'artifacts/local-mysql-junit.xml'], database_env)
                        check('mysql-concurrency', ['vendor/bin/phpunit', '--group', 'firewall-concurrency',
                                                   '--group', 'idempotency-concurrency', '--group', 'runtime-concurrency',
                                                   '--group', 'quarantine-concurrency', '--group', 'incident-export-concurrency', '--group', 'incident-concurrency', '--fail-on-skipped'], database_env)
                finally:
                    capture(docker + ['rm', '-f', identifier])
                    containers.remove(identifier)
            if not args.export_concurrency_only:
                check('benchmark', ['vendor/bin/phpunit', '--group', 'performance', '--fail-on-skipped'],
                      dict(env, XDEBUG_MODE='off'))
        finally:
            for identifier in containers:
                subprocess.run(docker + ['rm', '-f', identifier], stdout=subprocess.DEVNULL, check=False)
            if redis is not None:
                redis.terminate()
                try:
                    redis.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    redis.kill()
                    redis.wait()


if __name__ == '__main__':
    main()
