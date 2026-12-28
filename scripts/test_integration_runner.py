"""Contract tests for CI's mandatory PostgreSQL execution gate (no database)."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('integration_runner', Path(__file__).with_name('run-integration-tests.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

class IntegrationGateTests(unittest.TestCase):
    def invoke(self, events=(), code=0, env=None):
        valid = {key: 'postgres://test:test@127.0.0.1:5432/isolated' for key in runner.REQUIRED_ENV}
        if env is not None:
            valid = env
        process = type('Process', (), {'stdout': iter(json.dumps(e) + '\n' for e in events), 'wait': lambda self: code})()
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, valid, clear=True), patch.object(runner, 'ROOT', Path(directory)), patch.object(runner.sys, 'argv', ['runner']), patch.object(runner.subprocess, 'Popen', return_value=process) as popen, contextlib.redirect_stdout(io.StringIO()):
            old = os.umask(0o077)
            try:
                result = runner.main()
            finally:
                os.umask(old)
            return result, popen.called

    def passed(self):
        return [{'Package': p, 'Test': t, 'Action': 'pass'} for p, t in runner.REQUIRED]

    def test_missing_configuration_fails_before_go(self):
        self.assertEqual(self.invoke(env={}), (2, False))
        for missing in runner.REQUIRED_ENV:
            env = {k: 'postgres://test:test@localhost/test' for k in runner.REQUIRED_ENV if k != missing}
            self.assertEqual(self.invoke(env=env), (2, False))

    def test_nonlocal_database_rejected(self):
        self.assertEqual(self.invoke(env={k: 'postgres://test:test@example.com/test' for k in runner.REQUIRED_ENV}), (2, False))

    def test_every_required_suite_must_execute(self):
        self.assertEqual(self.invoke(self.passed()), (0, True))
        self.assertEqual(self.invoke(self.passed()[:-1]), (1, True))
        p, t = sorted(runner.REQUIRED)[0]
        self.assertEqual(self.invoke(self.passed() + [{'Package': p, 'Test': t + '/required child', 'Action': 'skip'}]), (1, True))
        self.assertEqual(self.invoke(self.passed(), code=1), (1, True))

    def test_platform_foundation_is_mandatory(self):
        platform = (runner.MODULE + '/internal/platform/auth', 'TestPostgresPlatformFoundation')
        self.assertIn(platform, runner.REQUIRED)
        self.assertIn('PLATFORM_TEST_DATABASE_URL', runner.REQUIRED_ENV)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != platform]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': platform[0], 'Test': platform[1] + '/constraints', 'Action': 'skip'}]), (1, True))

    def test_platform_authentication_is_mandatory(self):
        suite = (runner.MODULE + '/internal/platform/auth', 'TestPostgresPlatformAuthentication')
        self.assertIn(suite, runner.REQUIRED)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/replay', 'Action': 'skip'}]), (1, True))

    def test_provisioning_is_mandatory(self):
        suite = (runner.MODULE + '/internal/provisioning', 'TestPostgresProvisioning')
        self.assertIn(suite, runner.REQUIRED)
        self.assertIn('PROVISIONING_TEST_DATABASE_URL', runner.REQUIRED_ENV)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/rollback', 'Action': 'skip'}]), (1, True))

    def test_tenant_epoch_is_mandatory(self):
        suite = (runner.MODULE + '/internal/auth', 'TestPostgresTenantEpoch')
        self.assertIn(suite, runner.REQUIRED)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/epoch', 'Action': 'skip'}]), (1, True))

    def test_platform_onboarding_is_mandatory(self):
        suite = (runner.MODULE + '/internal/server', 'TestPostgresPlatformOnboarding')
        self.assertIn(suite, runner.REQUIRED)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/recipient proof', 'Action': 'skip'}]), (1, True))

    def test_tenant_rate_limiting_is_mandatory(self):
        suite = (runner.MODULE + '/internal/ratelimit', 'TestPostgresTenantRateLimit')
        self.assertIn(suite, runner.REQUIRED)
        missing = [event for event in self.passed() if (event['Package'], event['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/rollback', 'Action': 'skip'}]), (1, True))

    def test_observability_is_mandatory(self):
        suite = (runner.MODULE + '/internal/observability', 'TestPostgresObservability')
        self.assertIn(suite, runner.REQUIRED)
        missing = [e for e in self.passed() if (e['Package'], e['Test']) != suite]
        self.assertEqual(self.invoke(missing), (1, True))
        self.assertEqual(self.invoke(self.passed() + [{'Package': suite[0], 'Test': suite[1] + '/pool', 'Action': 'skip'}]), (1, True))

if __name__ == '__main__':
    unittest.main()
