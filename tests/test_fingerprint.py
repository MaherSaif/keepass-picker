"""Disposable session tests: no real biometric prompts, desktop input or user vault."""
import os
import socket
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from helpers import BIN, PROBE_PASSWORD, cleanup, make_vault, sandbox
sys.path.insert(0, BIN)
import keepass_agent as ka
import keepass_fingerprint as fp


class PrivateChannel(unittest.TestCase):
    def test_requires_fresh_success_for_every_release(self):
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with parent, child:
            parent.settimeout(3)
            code = '''
import socket, sys
sys.path.insert(0, sys.argv[1])
from keepass_fingerprint import serve
results = iter((False, True, False))
serve(socket.socket(fileno=0), lambda: next(results))
'''
            with subprocess.Popen([sys.executable, '-I', '-c', code, BIN], stdin=child) as proc:
                child.close()
                try:
                    self.assertEqual(parent.recv(16), b'ready')
                    parent.send(b'disposable')
                    self.assertEqual(parent.recv(16), b'stored')
                    for expected in (b'', b'disposable', b''):
                        parent.send(b'verify')
                        self.assertEqual(parent.recv(100), expected)
                finally:
                    parent.close()
                    proc.wait(timeout=3)
                self.assertEqual(proc.returncode, 0)

    def test_fprintd_terminal_match_required(self):
        self.assertTrue(fp.matched('verify-match', True))
        for status in ('verify-no-match', 'verify-retry-scan', 'verify-disconnected',
                       'verify-unknown-error', 'verify-match'):
            self.assertFalse(fp.matched(status, False))
            if status != 'verify-match':
                self.assertFalse(fp.matched(status, True))

    def test_only_daemon_signal_can_complete_verification(self):
        from gi.repository import Gio, GLib

        def attempt(status):
            bus = Mock()
            def call(dest, path, interface, method, *args):
                value = {'GetDefaultDevice': ('/device',), 'GetNameOwner': (':1.7',)}.get(method, ())
                if method == 'VerifyStart':
                    callback = bus.signal_subscribe.call_args.args[-1]
                    def emit(sender, code, done):
                        callback(bus, sender, '/device', fp.DEVICE, 'VerifyStatus',
                                 GLib.Variant('(sb)', (code, done)))
                    GLib.idle_add(emit, ':1.8', 'verify-match', True)
                    GLib.idle_add(emit, ':1.7', 'verify-match', False)
                    GLib.idle_add(emit, ':1.7', status, True)
                return Mock(unpack=lambda: value)
            bus.call_sync.side_effect = call
            with (patch.object(Gio, 'DBusConnection') as connection,
                  patch.object(fp.subprocess, 'run')):
                connection.new_for_address_sync.return_value = bus
                return fp.verify()

        self.assertFalse(attempt('verify-no-match'))
        self.assertTrue(attempt('verify-match'))

    def test_helper_death_falls_back_without_a_password(self):
        session = fp.Session()
        self.addCleanup(session.forget)
        self.assertTrue(session.remember(bytearray(b'probe')))
        session.process.kill()
        session.process.wait(timeout=3)
        self.assertIsNone(session.retrieve())
        self.assertIsNone(session.channel)


class FingerprintUnlock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = sandbox()
        cls.db = make_vault(cls.root)

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def setUp(self):
        self.cfg = dict(ka.DEFAULTS, database=self.db, fingerprint_unlock=True)
        monitor = Mock(generation=0, ready=True)
        monitor.poll.return_value = False
        self.enterContext(patch.object(ka, 'config_path', return_value=os.path.join(self.root, 'cfg')))
        self.enterContext(patch.object(ka, 'load_config', return_value=self.cfg))
        self.enterContext(patch.object(ka, 'LockMonitor', return_value=monitor))
        self.enterContext(patch.object(ka, 'notify'))
        self.prompt = self.enterContext(patch.object(ka, 'ask_password',
            side_effect=lambda *args: bytearray(PROBE_PASSWORD, 'utf8')))
        self.agent = ka.Agent()
        self.agent.publish = Mock()
        self.addCleanup(self.agent.vault.lock)
        self.session = self.agent.fingerprint
        self.addCleanup(self.session.forget)

    def cmd(self, cmd):
        return self.agent.handle({'cmd': cmd})

    def seed(self):
        self.assertEqual(self.cmd('unlock')['state'], 'unlocked')
        self.assertEqual(self.cmd('lock')['state'], 'locked')
        self.assertIsNotNone(self.session.channel)

    def test_timeout_then_scan_reopens_real_vault_and_forget_erases_cache(self):
        self.cmd('unlock')
        self.agent.last_activity -= 301
        self.agent.expire_if_idle()
        self.assertFalse(self.agent.vault.unlocked)
        secret = bytearray(PROBE_PASSWORD, 'utf8')
        with patch.object(self.session, 'retrieve', return_value=secret):
            self.assertEqual(self.cmd('unlock')['state'], 'unlocked')
        self.assertFalse(any(secret))
        self.prompt.assert_called_once()
        self.assertIn('/Plain', self.agent.entry_index)
        proc = self.session.process
        self.assertEqual(self.cmd('forget')['state'], 'locked')
        self.assertIsNotNone(proc.poll())
        self.cmd('unlock')
        self.assertEqual(self.prompt.call_count, 2)

    def test_scan_failure_requires_manual_password(self):
        self.seed()
        with patch.object(self.session, 'retrieve', return_value=None):
            self.assertEqual(self.cmd('unlock')['state'], 'unlocked')
        self.assertEqual(self.prompt.call_count, 2)

    def test_wrong_password_is_not_retained(self):
        self.prompt.side_effect = lambda *args: bytearray(b'wrong')
        with self.assertRaises(ka.LockedError):
            self.cmd('unlock')
        self.assertIsNone(self.session.channel)
        self.assertFalse(self.agent.vault.unlocked)

    def test_lock_during_scan_refuses_unlock(self):
        self.seed()
        def scan():
            self.agent.lock_monitor.generation += 1
            return bytearray(PROBE_PASSWORD, 'utf8')
        with patch.object(self.session, 'retrieve', side_effect=scan):
            with self.assertRaises(ka.LockedError):
                self.cmd('unlock')
        self.assertFalse(self.agent.vault.unlocked)

    def test_database_switch_revokes_session(self):
        self.seed()
        self.cfg['database'] = self.db + '.other'
        self.agent.config_stamp = -1
        self.agent.refresh_config()
        self.assertIsNone(self.session.channel)

    def test_disable_revokes_session(self):
        self.seed()
        self.cfg['fingerprint_unlock'] = False
        self.agent.config_stamp = -1
        self.agent.refresh_config()
        self.assertIsNone(self.session.channel)
        self.cmd('unlock')
        self.assertEqual(self.prompt.call_count, 2)
        self.assertIsNone(self.session.channel)
