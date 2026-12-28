#!/usr/bin/env python3
"""Run isolated-schema suites and reject missing configuration or skipped suites."""
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlparse

REQUIRED_ENV = ('AUTH_TEST_DATABASE_URL', 'PHASE3_TEST_DATABASE_URL', 'RBAC_TEST_DATABASE_URL', 'PLATFORM_TEST_DATABASE_URL', 'PROVISIONING_TEST_DATABASE_URL')
ROOT = Path(__file__).resolve().parent.parent
MODULE = (ROOT / 'go.mod').read_text().splitlines()[0].split()[1]
REQUIRED = {(MODULE + '/internal/auth', 'TestPostgresAuthentication'),
            (MODULE + '/internal/user', 'TestPostgresPhase3'),
            (MODULE + '/internal/rbac', 'TestPostgresRBAC'),
            (MODULE + '/internal/rbac', 'TestPostgresPermissionCache'),
            (MODULE + '/internal/rbac', 'TestPostgresHardening'),
            (MODULE + '/internal/platform/auth', 'TestPostgresPlatformFoundation'),
            (MODULE + '/internal/platform/auth', 'TestPostgresPlatformAuthentication'),
            (MODULE + '/internal/provisioning', 'TestPostgresProvisioning'),
            (MODULE + '/internal/auth', 'TestPostgresTenantEpoch'),
            (MODULE + '/internal/server', 'TestPostgresPlatformOnboarding'),
            (MODULE + '/internal/ratelimit', 'TestPostgresTenantRateLimit'),
            (MODULE + '/internal/observability', 'TestPostgresObservability')}

def main():
    os.umask(0o077)
    for key in REQUIRED_ENV:
        value = os.environ.get(key, '').strip()
        if not value:
            print('FAIL: required environment variable missing: ' + key)
            return 2
        try:
            target = urlparse(value)
            valid = target.scheme in ('postgres', 'postgresql') and target.hostname in ('localhost', '127.0.0.1', '::1') and bool(target.path.strip('/'))
        except ValueError:
            valid = False
        if not valid:
            print('FAIL: isolated test runner requires a loopback PostgreSQL URL: ' + key)
            return 2
    arguments = sys.argv[1:] or ['-coverprofile=coverage-integration.out']
    process = subprocess.Popen(['go', 'test', '-json', './...', '-count=1', *arguments],
                               cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    passed, skipped = set(), set()
    with (ROOT / 'coverage-integration.log').open('w') as log:
        for line in process.stdout:
            log.write(line)
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            package, name, action = event.get('Package', ''), event.get('Test', ''), event.get('Action')
            key = (package, name.split('/')[0])
            if action == 'skip' and key in REQUIRED:
                skipped.add((package, name))
            if action == 'pass' and (package, name) in REQUIRED:
                passed.add((package, name))
                print('PASS: ' + package.rsplit('/', 1)[-1] + '/' + name, flush=True)
            if action == 'fail':
                print('FAIL: ' + package + ('/' + name if name else ''), flush=True)
    code = process.wait()
    missing = REQUIRED - passed
    if code or missing or skipped:
        for package, name in sorted(missing):
            print('FAIL: required suite did not pass: ' + package + '/' + name)
        for package, name in sorted(skipped):
            print('FAIL: required suite or subtest skipped: ' + package + '/' + name)
        print('Private diagnostic output: coverage-integration.log')
        return 1
    print('PASS: all ' + str(len(REQUIRED)) + ' required PostgreSQL suites executed; none skipped')
    return 0

if __name__ == '__main__':
    sys.exit(main())
