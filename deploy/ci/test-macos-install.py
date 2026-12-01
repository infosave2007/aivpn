#!/usr/bin/env python3
"""Проверяет поведение скриптов PKG на временном дереве с имитацией launchd."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[2] / 'platforms/macos/pkg-scripts'


class InstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='aivpn-pkg-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        commands = self.root / 'bin'
        commands.mkdir()
        self.env = os.environ | {'PATH': f'{commands}:/usr/bin:/bin', 'STAND': str(self.root)}
        mocks = {
            'launchctl': '''echo "launchctl $*" >> "$STAND/calls"
case "$1" in
    print) test -e "$STAND/registered";;
    bootout) rm -f "$STAND/registered";;
    enable) ;;
    bootstrap)
        test ! -e "$STAND/denied" || exit 5
        touch "$STAND/registered"
        if test -e "$STAND/ready"; then
            python3 -c 'import os, socket; s=socket.socket(socket.AF_UNIX); s.bind(os.environ["STAND"]+"/var/run/aivpn/helper.sock")'
        fi;;
    *) exit 8;;
esac''',
            'sleep': ':',
            'pgrep': 'test -e "$STAND/unmanaged"',
            'xattr': ':',
            'chown': ':',
            'pkill': 'echo "pkill $*" >> "$STAND/calls"; test -e "$STAND/stubborn" || rm -f "$STAND/unmanaged"',
        }
        for name, body in mocks.items():
            command = commands / name
            command.write_text('#!/bin/sh\n' + body + '\n')
            command.chmod(0o700)
        for entry in ['Library/LaunchDaemons/com.aivpn.helper.plist',
                      'Library/PrivilegedHelperTools/aivpn-helper', 'var/log/aivpn-postinstall.log',
                      'var/run/aivpn/client.pid', 'var/run/aivpn/client.log']:
            file = self.root / entry
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('previous')
        (self.root / 'calls').touch()

    def script(self, stage, volume='/'):
        source = (SCRIPTS / stage).read_text()
        source = source.replace('/Library/', str(self.root) + '/Library/')
        source = source.replace('/var/', str(self.root) + '/var/')
        return subprocess.run(['bash', '-c', source, stage, 'pkg', '/', volume],
                              env=self.env, capture_output=True, timeout=5, text=True)

    def test_upgrade_stops_its_daemon_and_keeps_log_and_pid(self):
        (self.root / 'registered').touch()
        (self.root / 'ready').touch()
        for stage in ['preinstall', 'postinstall']:
            result = self.script(stage)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = (self.root / 'calls').read_text()
        self.assertIn('launchctl bootout system/com.aivpn.helper', calls)
        self.assertNotIn('pkill', calls)
        for name in ['client.log', 'client.pid']:
            self.assertEqual((self.root / 'var/run/aivpn' / name).read_text(), 'previous')

    def test_failure_to_register_or_get_ready_fails_installation(self):
        (self.root / 'denied').touch()
        self.assertNotEqual(self.script('postinstall').returncode, 0)
        (self.root / 'denied').unlink()
        self.assertNotEqual(self.script('postinstall').returncode, 0)
        (self.root / 'unmanaged').touch()
        (self.root / 'stubborn').touch()
        self.assertNotEqual(self.script('preinstall').returncode, 0)
        self.assertIn('pkill -KILL -x -u 0 aivpn-helper', (self.root / 'calls').read_text())

    def test_helper_started_outside_launchd_is_stopped_for_the_upgrade(self):
        (self.root / 'unmanaged').touch()
        result = self.script('preinstall')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = (self.root / 'calls').read_text()
        self.assertIn('pkill -TERM -x -u 0 aivpn-helper', calls)
        self.assertNotIn('-KILL', calls)

    def test_disabled_service_is_enabled_before_bootstrap(self):
        (self.root / 'ready').touch()
        result = self.script('postinstall')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = (self.root / 'calls').read_text().splitlines()
        self.assertLess(calls.index('launchctl enable system/com.aivpn.helper'),
                        calls.index('launchctl bootstrap system ' + str(self.root) +
                                    '/Library/LaunchDaemons/com.aivpn.helper.plist'))

    def test_other_volume_leaves_the_running_system_alone(self):
        for stage in ['preinstall', 'postinstall']:
            self.assertEqual(self.script(stage, '/Volumes/Other').returncode, 0)
        self.assertEqual((self.root / 'calls').read_text(), '')


if __name__ == '__main__':
    unittest.main()
