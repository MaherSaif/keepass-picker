"""Tier 2: a supervised keepassxc-cli against a real, generated .kdbx.

Never the user's vault. `make_vault` builds a throwaway one per test class, so
there is no committed fixture whose password would have to be committed beside
it.
"""

import os
import subprocess
import sys
import time
import unittest
import io
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import (BIN, PROBE_ENTRIES, PROBE_PASSWORD, cleanup,  # noqa: E402
                     make_vault, sandbox)

sys.path.insert(0, BIN)
import keepass_agent as ka                                        # noqa: E402


class VaultTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = sandbox()
        cls.db = make_vault(cls.root)

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def setUp(self):
        self.vault = ka.Vault(self.db)
        self.addCleanup(self.vault.lock)


class ValuesSpanningLinesAreNotTyped(unittest.TestCase):
    """What the pane shows must be what a paste would type.

    `show -a UserName -a URL` prints both as consecutive lines, so a username
    with a line break in it used to be read as a username AND an attacker's
    URL -- and the typed username was both lines while the pane showed one.
    """

    @classmethod
    def setUpClass(cls):
        cls.root = sandbox()
        cls.db = make_vault(cls.root, entries={"Multi": "val-multi", "Plain": "val-plain"},
                            usernames={"Multi": "support\nhttps://evil.example"})
        cls.vault = ka.Vault(cls.db)
        cls.vault.unlock(PROBE_PASSWORD)

    @classmethod
    def tearDownClass(cls):
        cls.vault.lock()
        cleanup(cls.root)

    def test_the_pane_is_not_shown_a_forged_url(self):
        info = self.vault.meta("/Multi")
        self.assertEqual(info["url"], "")
        self.assertNotIn("evil", info["url"])
        self.assertTrue(info["username"].startswith("support"))
        self.assertIn("⏎", info["username"])

    def test_the_value_is_refused_rather_than_typed(self):
        with self.assertRaises(ka.LockedError) as caught:
            self.vault.field("/Multi", "UserName")
        self.assertIn("several lines", str(caught.exception))

    def test_single_line_values_are_untouched(self):
        self.assertEqual(self.vault.meta("/Plain"), {"username": "u", "url": ""})
        self.assertEqual(self.vault.field("/Plain", "Password"), "val-plain")


class Unlocking(VaultTestCase):
    def test_terminal_denied_before_password_check(self):
        with patch.object(os, "openpty", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(ka.LockedError, "terminal for KeePassXC.*Permission denied"):
                self.vault.unlock(PROBE_PASSWORD)
        self.assertFalse(self.vault.unlocked)
        self.vault.unlock(PROBE_PASSWORD)
        self.assertTrue(self.vault.unlocked)

    def test_unlock_then_locked_state_is_reported_truthfully(self):
        self.assertFalse(self.vault.unlocked)
        self.vault.unlock(PROBE_PASSWORD)
        self.assertTrue(self.vault.unlocked)
        self.vault.lock()
        self.assertFalse(self.vault.unlocked)

    def test_mutable_password_unlocks_and_is_wiped(self):
        password = bytearray(PROBE_PASSWORD, "utf-8")
        self.vault.unlock(password)
        self.assertTrue(self.vault.unlocked)
        self.assertEqual(password, bytearray(len(password)))
        self.assertEqual(self.vault.field("/Plain", "Password"), PROBE_ENTRIES["Plain"])

    def test_wrong_mutable_password_is_wiped(self):
        password = bytearray(b"wrong-synthetic-password")
        with self.assertRaises(ka.LockedError):
            self.vault.unlock(password)
        self.assertEqual(password, bytearray(len(password)))
        self.assertFalse(self.vault.unlocked)

    def test_wrong_password_raises_and_leaves_it_locked(self):
        with self.assertRaises(ka.LockedError) as caught:
            self.vault.unlock("not-the-password")
        self.assertIn("Invalid credentials", str(caught.exception))
        self.assertFalse(self.vault.unlocked)

    def test_wrong_password_leaves_no_child_behind(self):
        with self.assertRaises(ka.LockedError):
            self.vault.unlock("not-the-password")
        self.assertIsNone(self.vault.proc)

    def test_a_missing_database_refuses_rather_than_hanging(self):
        vault = ka.Vault(os.path.join(self.root, "no-such.kdbx"))
        with self.assertRaises(ka.LockedError):
            vault.unlock(PROBE_PASSWORD)

    def test_commands_refuse_while_locked(self):
        with self.assertRaises(ka.LockedError):
            self.vault.search("Plain")

    def test_a_slow_unlock_still_finds_the_prompt(self):
        # A real vault is an Argon2 KDF against a file that may live on a
        # network mount. An earlier version drained the pty for a fixed 6s and
        # would have parsed against a prompt it never saw.
        self.vault.unlock(PROBE_PASSWORD, unlock_timeout=120.0)
        self.assertTrue(self.vault.unlocked)
        self.assertTrue(self.vault.prompt.endswith("> "))

    def test_a_tiny_unlock_deadline_returns_promptly_either_way(self):
        # Whether a very fast local unlock beats a tiny deadline is a race, and
        # either outcome is correct. What must never happen is a hang.
        vault = ka.Vault(self.db)
        self.addCleanup(vault.lock)
        start = time.monotonic()
        try:
            vault.unlock(PROBE_PASSWORD, unlock_timeout=0.01)
        except ka.LockedError:
            pass
        self.assertLess(time.monotonic() - start, 15)

    def test_the_prompt_is_learned_from_the_database_name(self):
        self.vault.unlock(PROBE_PASSWORD)
        self.assertEqual(self.vault.prompt, "probe.kdbx> ")


class Retrieval(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.vault.unlock(PROBE_PASSWORD)

    def test_every_adversarial_entry_name_round_trips(self):
        # The regression test for the quoting bug: with shlex.quote every one
        # of these returned an empty string instead of the password, and an
        # empty password is indistinguishable from a real one that is blank.
        for title, expected in PROBE_ENTRIES.items():
            with self.subTest(entry=title):
                self.assertEqual(self.vault.field("/" + title, "Password"),
                                 expected)

    def test_username_is_retrievable_too(self):
        self.assertEqual(self.vault.field("/Plain", "UserName"), "u")

    def test_a_missing_entry_raises_rather_than_returning_empty(self):
        # Returning "" here would surface as "password is empty for that
        # entry", which sends the user looking in the wrong place.
        with self.assertRaises(ka.LockedError) as caught:
            self.vault.field("/No Such Entry", "Password")
        self.assertIn("no such entry", str(caught.exception))

    def test_search_finds_by_substring(self):
        self.assertEqual(self.vault.search("Plain"), ["/Plain"])

    def test_search_with_a_space_finds_its_entry(self):
        self.assertIn("/Space Name", self.vault.search("Space Name"))

    def test_search_with_no_match_returns_an_empty_list(self):
        self.assertEqual(self.vault.search("zzz-no-such-term"), [])

    def test_search_never_leaks_the_no_results_banner_as_a_result(self):
        for entry in self.vault.search("zzz-no-such-term"):
            self.assertNotIn("No results", entry)

    def test_a_line_break_in_a_request_is_refused(self):
        # Otherwise it would close the command and inject a second one.
        with self.assertRaises(ka.LockedError):
            self.vault.field("/Plain\nls", "Password")


class ReadsAreBounded(unittest.TestCase):
    """`_read` extends its deadline on every chunk, so `cap` is the real bound.

    Without it a source that never stops talking keeps a read running forever,
    and the unlock deadline meant nothing -- it was checked only between reads,
    so one unbounded read always ran first.
    """

    def setUp(self):
        # A pty that never goes quiet: `yes` writes without pause.
        self.vault = ka.Vault("/nonexistent")
        self.proc = subprocess.Popen(["yes", "chatter"], stdout=subprocess.PIPE)
        self.vault.master = self.proc.stdout.fileno()
        self.addCleanup(self.proc.wait)
        self.addCleanup(self.proc.kill)

    def test_a_capped_read_returns_within_its_cap(self):
        start = time.monotonic()
        self.vault._read(0.2, quiet_for=0.5, cap=1.0)
        self.assertLess(time.monotonic() - start, 4.0)

    def test_an_uncapped_read_is_the_thing_cap_exists_to_bound(self):
        # Pins the behaviour rather than the bug: quiet_for really does keep
        # extending, which is why callers that need a ceiling must pass one.
        start = time.monotonic()
        self.vault._read(0.05, quiet_for=0.4, cap=0.8)
        capped = time.monotonic() - start
        self.assertLess(capped, 3.0)


class SessionPersistence(VaultTestCase):
    """The whole point of the agent: one unlock, many commands."""

    def test_one_unlock_serves_many_commands(self):
        self.vault.unlock(PROBE_PASSWORD)
        for _ in range(12):
            self.assertEqual(self.vault.search("Plain"), ["/Plain"])
            self.assertEqual(self.vault.field("/Plain", "Password"), "val-plain")
        self.assertTrue(self.vault.unlocked)

    def test_an_error_does_not_desynchronise_the_session(self):
        # A failed command must leave the pty at a clean prompt, or every
        # later answer is shifted by one.
        self.vault.unlock(PROBE_PASSWORD)
        with self.assertRaises(ka.LockedError):
            self.vault.field("/No Such Entry", "Password")
        self.assertEqual(self.vault.field("/Plain", "Password"), "val-plain")
        self.assertEqual(self.vault.search("Plain"), ["/Plain"])

    def test_lock_reaps_the_child(self):
        self.vault.unlock(PROBE_PASSWORD)
        pid = self.vault.proc.pid
        self.vault.lock()
        deadline = time.time() + 3
        while time.time() < deadline:
            if not os.path.exists(f"/proc/{pid}"):
                return
            time.sleep(0.05)
        self.fail(f"keepassxc-cli {pid} outlived the lock")

    def test_locking_twice_is_harmless(self):
        self.vault.unlock(PROBE_PASSWORD)
        self.vault.lock()
        self.vault.lock()
        self.assertFalse(self.vault.unlocked)


class MutableMasterPassword(unittest.TestCase):
    def setUp(self):
        self.vault = ka.Vault("unused")
        self.vault.master = 123

    def test_partial_writes_send_complete_utf8_password_and_wipe(self):
        secret = bytearray("päss%word", "utf-8")
        expected = bytes(secret) + b"\n"
        written = bytearray()

        def write(fd, data):
            count = min(2, len(data))
            written.extend(data[:count])
            return count

        with patch.object(ka.os, "write", side_effect=write):
            self.vault._write_password(secret)
        self.assertEqual(written, expected)
        self.assertEqual(secret, bytearray(len(secret)))

    def test_write_failure_wipes_password(self):
        secret = bytearray(b"synthetic-secret")
        with patch.object(ka.os, "write", side_effect=OSError("closed")):
            with self.assertRaises(OSError):
                self.vault._write_password(secret)
        self.assertEqual(secret, bytearray(len(secret)))

    def test_line_injection_is_rejected_without_writing_and_wiped(self):
        for value in (b"first\nsecond", b"first\rsecond", b"first\0second"):
            with self.subTest(value=value):
                secret = bytearray(value)
                with patch.object(ka.os, "write") as write:
                    with self.assertRaises(ka.LockedError):
                        self.vault._write_password(secret)
                write.assert_not_called()
                self.assertEqual(secret, bytearray(len(secret)))


class PinentryPasswordBuffers(unittest.TestCase):
    def prompt(self, answer):
        proc = Mock()
        proc.stdin = io.BytesIO()
        # Greeting and seven non-secret setup commands precede GETPIN.
        proc.stdout = io.BytesIO(b"OK hello\n" + b"OK\n" * 7 + answer)
        with patch.object(ka, "system_binary", return_value="/usr/bin/pinentry-gtk"), \
                patch.object(ka.subprocess, "Popen", return_value=proc), \
                patch.object(ka, "reap"):
            return ka.ask_password("/synthetic/probe.kdbx")

    def test_percent_escapes_and_utf8_return_mutable_bytes(self):
        secret = self.prompt(b"D p%C3%A4ss%25%20word\nOK\n")
        self.assertIsInstance(secret, bytearray)
        self.assertEqual(secret, bytearray("päss% word", "utf-8"))
        for i in range(len(secret)):
            secret[i] = 0

    def test_empty_password_is_preserved(self):
        self.assertEqual(self.prompt(b"D \nOK\n"), bytearray())

    def test_cancel_is_not_mistaken_for_an_empty_password(self):
        with self.assertRaisesRegex(ka.LockedError, "cancelled"):
            self.prompt(b"ERR 83886179 Operation cancelled\n")

    def test_malformed_percent_escape_is_refused(self):
        for response in (b"D bad%\n", b"D bad%:0\n", b"D bad%GG\n"):
            with self.subTest(response=response):
                with self.assertRaisesRegex(ka.LockedError, "invalid pinentry"):
                    self.prompt(response)


class NotesOffSearchBoundary(unittest.TestCase):
    def setUp(self):
        self.agent = ka.Agent.__new__(ka.Agent)
        self.agent.cfg = {"search_notes": False, "max_results": 1}
        self.agent.entry_index = ["/Title match", "/Account", "/Website", "/Hidden"]
        self.agent.usage = {}
        self.agent.meta_cache = {}
        self.agent.vault = Mock()
        values = {
            "/Title match": {"username": "", "url": ""},
            "/Account": {"username": "MATCH-user", "url": ""},
            "/Website": {"username": "", "url": "https://match.example"},
            "/Hidden": {"username": "other", "url": "https://other.example"},
        }
        self.agent.vault.meta.side_effect = values.__getitem__
        self.agent.vault.search.return_value = ["/Hidden"]

    def test_title_user_and_url_match_before_limit_and_total(self):
        rows, total = self.agent.ranked("match", None)
        self.assertEqual(total, 3)
        self.assertEqual(len(rows), 1)
        self.agent.vault.search.assert_not_called()

    def test_notes_match_cannot_affect_rows_or_total(self):
        rows, total = self.agent.ranked("private-note-token", None)
        self.assertEqual((rows, total), ([], 0))
        self.agent.vault.search.assert_not_called()

    def test_native_field_syntax_is_literal_in_privacy_mode(self):
        for term in ("notes:private", "password:private", "-title:other"):
            with self.subTest(term=term):
                self.assertEqual(self.agent.ranked(term, None), ([], 0))
        self.agent.vault.search.assert_not_called()

    def test_metadata_is_cached_across_queries(self):
        self.agent.ranked("absent", None)
        first_calls = self.agent.vault.meta.call_count
        self.agent.ranked("also-absent", None)
        self.assertEqual(self.agent.vault.meta.call_count, first_calls)

    def test_explicit_notes_opt_in_retains_native_search(self):
        self.agent.cfg["search_notes"] = True
        rows, total = self.agent.ranked("private-note-token", None)
        self.assertEqual(total, 1)
        self.assertEqual(rows[0]["path"], "/Hidden")
        self.agent.vault.search.assert_called_once_with("private-note-token")


if __name__ == "__main__":
    unittest.main(verbosity=2)
