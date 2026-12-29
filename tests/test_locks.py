"""Lock safety using private socket pairs and a fake vault; no desktop I/O."""

import os
import socket
import struct
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "bin"))
import keepass_agent as ka
import keepass_lock as kl


def frame(obj, opcode, payload=b""):
    return struct.pack("=II", obj, ((len(payload) + 8) << 16) | opcode) + payload


class Monitor:
    ready = True
    generation = 0
    locked = False

    def poll(self):
        return self.locked

    def close(self):
        pass


class Vault:
    def __init__(self):
        self.proc = object()
        self.unlocked = True
        self.database = "test.kdbx"
        self.opened_at = 1

    def lock(self):
        self.proc = None
        self.unlocked = False


def agent():
    a = ka.Agent.__new__(ka.Agent)
    a.cfg = {"idle_timeout": 300, "absolute_timeout": 1800}
    a.last_activity = a.unlocked_since = 100.0
    a.lock_monitor = Monitor()
    a.fingerprint = ka.Session()
    a.monitor_generation = a.lock_generation = 0
    a.expiring = False
    a.vault = Vault()
    a.entry_index = ["entry"]
    a.meta_cache = {"entry": "metadata"}
    a.publish = Mock()
    a.cancel_delivery = Mock()
    a.refresh_config = Mock()
    return a


class Expiration(unittest.TestCase):
    def test_idle_deadline_locks_and_discards_cached_entries(self):
        a = agent()
        with patch.object(ka.time, "monotonic", return_value=400):
            a.expire_if_idle()
        self.assertFalse(a.vault.unlocked)
        self.assertIsNone(a.entry_index)
        self.assertEqual(a.meta_cache, {})
        a.cancel_delivery.assert_called_once()

    def test_successful_activity_never_extends_absolute_lifetime(self):
        a = agent()
        with patch.object(ka.time, "monotonic", return_value=1890):
            a.touch()
            self.assertEqual(a.idle_remaining(), 10)
        with patch.object(ka.time, "monotonic", return_value=1900):
            a.expire_if_idle()
        self.assertFalse(a.vault.unlocked)

    def test_search_cannot_keep_unlocked_vault_alive(self):
        a = agent()
        a.ranked = Mock(return_value=([{"path": "entry"}], 1))
        with patch.object(ka.time, "monotonic", return_value=399):
            self.assertTrue(a.handle({"cmd": "search"})["ok"])
        with patch.object(ka.time, "monotonic", return_value=400):
            with self.assertRaises(ka.LockedError):
                a.handle({"cmd": "search"})
        self.assertEqual(a.ranked.call_count, 1)

    def test_screen_lock_and_monitor_failure_both_revoke_vault(self):
        a = agent()
        a.lock_monitor.locked = True
        with patch.object(ka.time, "monotonic", return_value=101):
            with self.assertRaises(ka.LockedError):
                a.require_unlocked()
        self.assertFalse(a.vault.unlocked)

    def test_lock_followed_immediately_by_unlock_still_revokes_vault(self):
        a = agent()
        a.lock_monitor.generation = 1
        with patch.object(ka.time, "monotonic", return_value=101):
            a.expire_if_idle()
        self.assertFalse(a.vault.unlocked)

    def test_screen_lock_during_password_prompt_prevents_unlock(self):
        a = agent()
        a.vault.lock()
        a.vault.unlock = Mock()

        def prompt(*args):
            a.lock_monitor.generation += 1
            return bytearray(b"probe")

        with patch.object(ka.time, "monotonic", return_value=101), \
                patch.object(ka, "ask_password", side_effect=prompt):
            with self.assertRaises(ka.LockedError):
                a.handle({"cmd": "unlock"})
        a.vault.unlock.assert_not_called()

    def test_watchdog_locks_during_blocking_request(self):
        # Exercise the actual serve-installed signal timer, not a mocked tick.
        a = agent()
        a.last_activity = a.unlocked_since = time.monotonic()
        a.cfg["idle_timeout"] = 0.04
        a.owns = Mock(return_value=True)
        a.socket_id = None
        server, conn = Mock(), Mock()
        a.serve_one = Mock(side_effect=lambda _: time.sleep(0.25))
        server.accept.return_value = conn, None
        observed = []

        def owns(_):
            if a.serve_one.called:
                observed.append(a.vault.unlocked)
                return False
            return True

        a.owns.side_effect = owns
        with patch.object(ka, "socket_path", return_value="/unused/socket"), \
                patch.object(ka, "runtime_dir", return_value="/unused"), \
                patch.object(ka.os, "open", return_value=7), \
                patch.object(ka.fcntl, "flock"), \
                patch.object(ka.os, "unlink"), \
                patch.object(ka.os, "chmod"), \
                patch.object(ka.os, "stat", return_value=SimpleNamespace(st_dev=1, st_ino=2)), \
                patch.object(ka.socket, "socket", return_value=server), \
                patch.object(ka, "write_private_text"), \
                patch.object(ka.select, "select", return_value=([server], [], [])):
            a.serve()
        self.assertEqual(observed, [False])


class Protocol(unittest.TestCase):
    def connection(self):
        client, compositor = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(compositor.close)
        m = kl.LockMonitor.__new__(kl.LockMonitor)
        m.sock = client
        m.ready = True
        m.locked = False
        m.generation = 0
        m.buffer = b""
        m.manager = 9
        return m, compositor

    def test_partial_and_batched_lock_events(self):
        m, compositor = self.connection()
        event = frame(5, 0)
        compositor.sendall(event[:3])
        self.assertFalse(m.poll())
        compositor.sendall(event[3:] + frame(5, 1))
        self.assertFalse(m.poll())
        self.assertEqual(m.generation, 1)

    def test_disconnect_is_locked_not_unlocked(self):
        m, compositor = self.connection()
        compositor.close()
        self.assertTrue(m.poll())
        self.assertFalse(m.ready)

    def test_notifier_disappearance_revokes_monitor(self):
        m, compositor = self.connection()
        compositor.sendall(frame(2, 1, struct.pack("=I", 9)))
        self.assertTrue(m.poll())

    def test_missing_protocol_blocks_unlock(self):
        registry_done = frame(3, 0, struct.pack("=I", 0))
        transport = Mock()
        transport.recv.return_value = registry_done
        with patch.object(kl.socket, "socket", return_value=transport), \
                patch.object(kl.select, "select", return_value=([transport], [], [])), \
                patch.dict(os.environ, {"WAYLAND_DISPLAY": "/private/test-wayland"}):
            m = kl.LockMonitor()
        self.assertTrue(m.poll())
        self.assertFalse(m.ready)

    def test_initial_lock_state_is_known_only_after_roundtrip(self):
        interface = b"hyprland_lock_notifier_v1\0"
        registry = (struct.pack("=II", 9, len(interface)) + interface
                    + b"\0" * (-len(interface) % 4) + struct.pack("=I", 1))
        for initially_locked in (False, True):
            with self.subTest(initially_locked=initially_locked):
                transport = Mock()
                transport.recv.side_effect = [
                    frame(2, 0, registry) + frame(3, 0, struct.pack("=I", 0)),
                    (frame(5, 0) if initially_locked else b"")
                    + frame(6, 0, struct.pack("=I", 0)),
                ]
                with patch.object(kl.socket, "socket", return_value=transport), \
                        patch.object(kl.select, "select", return_value=([transport], [], [])), \
                        patch.dict(os.environ, {"WAYLAND_DISPLAY": "/private/test-wayland"}):
                    m = kl.LockMonitor()
                self.assertTrue(m.ready)
                self.assertEqual(m.locked, initially_locked)
                m.close()


if __name__ == "__main__":
    unittest.main()
