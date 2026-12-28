"""Delivery boundary tests: no desktop process or real input is used."""
import importlib.machinery
import importlib.util
import io
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

BIN = os.path.join(os.path.dirname(os.path.dirname(__file__)), "bin")
sys.path.insert(0, BIN)
import keepass_agent as agent

loader = importlib.machinery.SourceFileLoader(
    "delivery_insert", os.path.join(BIN, "keepass-picker-insert"))
spec = importlib.util.spec_from_loader(loader.name, loader)
insert = importlib.util.module_from_spec(spec)
loader.exec_module(insert)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.target = {"address": "0x123", "class": "browser", "title": "Login"}
        self.agent = object.__new__(agent.Agent)
        self.agent.cfg = {"fill_step_delay": 0}
        self.agent.vault = SimpleNamespace(unlocked=True, field=Mock(return_value="secret"))
        self.agent.expire_if_idle = Mock()
        self.agent.touch = Mock()
        self.agent.record_use = Mock()
        self.stack = []
        for name, result in [("focused_window", self.target),
                             ("approve_delivery", True), ("paste", True),
                             ("press", True), ("notify", None)]:
            context = patch.object(agent, name, return_value=result)
            setattr(self, name, context.start())
            self.stack.append(context)
        self.addCleanup(lambda: [p.stop() for p in reversed(self.stack)])

    def deliver(self, steps=None, request=None):
        return self.agent.deliver("Mail/account", steps or [("field", "Password")],
                                  request if request is not None else
                                  {"expect_window": "0x123"})

    def test_target_required_even_with_caller_approval(self):
        self.assertFalse(self.deliver(request={"approved": True})["ok"])
        self.approve_delivery.assert_not_called()
        self.agent.vault.field.assert_not_called()

    def test_local_opt_out_skips_prompt_for_insert_and_fill(self):
        self.agent.cfg["confirm_delivery"] = False
        self.assertTrue(self.deliver()["ok"])
        self.assertTrue(self.deliver([("field", "UserName"), ("key", "Tab"),
                                      ("field", "Password")])["ok"])
        self.approve_delivery.assert_not_called()
        self.assertEqual(self.paste.call_count, 3)

    def test_opt_out_still_blocks_changed_focus(self):
        self.agent.cfg["confirm_delivery"] = False
        self.focused_window.side_effect = [self.target, {"address": "0xbad"}]
        self.assertFalse(self.deliver()["ok"])
        self.agent.vault.field.assert_not_called()
        self.paste.assert_not_called()

    def test_request_or_malformed_setting_cannot_waive_confirmation(self):
        self.approve_delivery.return_value = False
        for value in (True, None, 0, "false", [], {}):
            with self.subTest(value=value):
                self.agent.cfg["confirm_delivery"] = value
                self.assertFalse(self.deliver(request={
                    "expect_window": "0x123", "confirm_delivery": False})["ok"])
        self.agent.vault.field.assert_not_called()

    def test_cancellation_reads_no_secret(self):
        self.approve_delivery.return_value = False
        self.assertFalse(self.deliver()["ok"])
        self.agent.vault.field.assert_not_called()
        self.notify.assert_called()

    def test_approval_binds_entry_fields_and_target(self):
        self.assertTrue(self.deliver()["ok"])
        self.approve_delivery.assert_called_once_with(
            "Mail/account", self.target, self.agent.cfg, ["Password"])

    def test_lock_during_approval_reads_no_secret(self):
        self.approve_delivery.side_effect = lambda *a: setattr(
            self.agent.vault, "unlocked", False) or True
        self.assertFalse(self.deliver()["ok"])
        self.agent.vault.field.assert_not_called()

    def test_focus_changed_by_confirmation_reads_no_secret(self):
        self.focused_window.side_effect = [self.target, {"address": "other"}]
        self.assertFalse(self.deliver()["ok"])
        self.agent.vault.field.assert_not_called()

    def test_field_failure_notifies_without_output(self):
        self.agent.vault.field.side_effect = agent.LockedError("read failed")
        self.assertFalse(self.deliver()["ok"])
        self.paste.assert_not_called()
        self.notify.assert_called()

    def test_lock_after_field_read_prevents_output(self):
        def field(*args):
            self.agent.vault.unlocked = False
            return "secret"
        self.agent.vault.field.side_effect = field
        self.assertFalse(self.deliver()["ok"])
        self.paste.assert_not_called()

    def test_lock_after_first_output_prevents_second_field(self):
        self.paste.side_effect = lambda *a, **kw: setattr(
            self.agent.vault, "unlocked", False) or True
        self.assertFalse(self.deliver([("field", "UserName"),
                                       ("field", "Password")])["ok"])
        self.assertEqual(self.agent.vault.field.call_count, 1)
        self.agent.record_use.assert_not_called()

    def test_failed_output_does_not_record_success(self):
        self.paste.return_value = False
        self.assertFalse(self.deliver()["ok"])
        self.agent.record_use.assert_not_called()
        self.notify.assert_called()

    def test_failed_navigation_stops_before_password(self):
        self.press.return_value = False
        self.assertFalse(self.deliver([("field", "UserName"), ("key", "Tab"),
                                       ("field", "Password")])["ok"])
        self.assertEqual(self.agent.vault.field.call_count, 1)
        self.agent.record_use.assert_not_called()

    def test_expiration_checked_after_approval_read_and_output(self):
        self.assertTrue(self.deliver()["ok"])
        self.assertGreaterEqual(self.agent.expire_if_idle.call_count, 4)

    def test_focus_change_before_tab_stops_sequence(self):
        self.paste.side_effect = lambda *a, **kw: self.focused_window.configure_mock(
            return_value={"address": "other"}) or True
        self.assertFalse(self.deliver([("field", "UserName"), ("key", "Tab"),
                                       ("field", "Password")])["ok"])
        self.press.assert_not_called()


class ProcessFailureTests(unittest.TestCase):
    def test_key_process_failure_propagates(self):
        with patch.object(agent, "system_binary", return_value="/usr/bin/wtype"), \
             patch.object(agent.subprocess, "run", return_value=SimpleNamespace(returncode=1)):
            self.assertFalse(agent.press("Tab"))

    def test_helper_is_registered_for_cancellation_and_cleared(self):
        with patch.object(agent.subprocess, "Popen") as popen:
            popen.return_value.returncode = 0
            callback = Mock()
            self.assertTrue(agent.paste("secret",
                                        {"paste_key": "shift+Insert", "pre_type_delay": 0},
                                        "x", on_process=callback))
            self.assertEqual(callback.call_args_list,
                             [unittest.mock.call(popen.return_value),
                              unittest.mock.call(None)])

    def test_cancel_delivery_reaps_active_helper(self):
        instance = object.__new__(agent.Agent)
        instance.delivery_proc = Mock()
        proc = instance.delivery_proc
        with patch.object(agent, "reap") as reap:
            instance.cancel_delivery()
            reap.assert_called_once_with(proc, 0)
            self.assertIsNone(instance.delivery_proc)

    def test_helper_spawn_failure_propagates(self):
        with patch.object(agent.subprocess, "Popen", side_effect=OSError):
            self.assertFalse(agent.paste("secret",
                                        {"paste_key": "shift+Insert", "pre_type_delay": 0},
                                        "x"))

    def test_clipboard_opt_in_is_strict_and_secret_only_on_stdin(self):
        for fallback, expected in [(True, "1"), (False, "0"), ("true", "0")]:
            with self.subTest(fallback=fallback), \
                 patch.object(agent.subprocess, "Popen") as popen:
                popen.return_value.returncode = 0
                self.assertTrue(agent.paste("secret", {
                    "paste_key": "shift+Insert", "pre_type_delay": 0,
                    "clipboard_fallback": fallback}, "x"))
                self.assertEqual(len(popen.call_args.args[0]), 1)
                self.assertNotIn("secret", repr(popen.call_args))
                self.assertEqual(popen.call_args.kwargs["env"][
                    "KEEPASS_PICKER_CLIPBOARD_FALLBACK"], expected)
                popen.return_value.communicate.assert_called_once_with(
                    b"secret", timeout=agent.MAX_DELAY * 2 + 10)


class ApprovalTests(unittest.TestCase):
    def test_confirmation_is_separate_and_protocol_escaped(self):
        target = {"address": "0x123", "class": "browser", "title": "x\nCONFIRM"}
        with patch.object(agent, "system_binary", return_value="/usr/bin/pinentry-qt"), \
             patch.object(agent.subprocess, "run", return_value=SimpleNamespace(
                 returncode=0, stdout="OK\n" * 7)) as run:
            self.assertTrue(agent.approve_delivery("Mail\nentry", target, {}, ["Password"]))
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["/usr/bin/pinentry-qt"])
            self.assertIn("Mail%0Aentry", kwargs["input"])
            self.assertIn("Fields: Password", kwargs["input"])
            self.assertIn("x%0ACONFIRM", kwargs["input"])
            self.assertIn("\nCONFIRM\n", kwargs["input"])
            self.assertLess(kwargs["timeout"], 60)

    def test_protocol_error_cannot_count_as_approval(self):
        with patch.object(agent, "system_binary", return_value="/usr/bin/pinentry-qt"), \
             patch.object(agent.subprocess, "run", return_value=SimpleNamespace(
                 returncode=0, stdout="OK\n" * 6 + "ERR cancelled\n")):
            self.assertFalse(agent.approve_delivery("entry", {"address": "x"}, {}))


class InsertTests(unittest.TestCase):
    def run_insert(self, secret=b"aB3!", active="English (US)", variant="", fallback=None):
        env = {"KEEPASS_PICKER_EXPECT_WINDOW": "x",
               "KEEPASS_PICKER_PRE_TYPE_DELAY": "0"}
        if fallback is not None:
            env["KEEPASS_PICKER_CLIPBOARD_FALLBACK"] = fallback
        import json
        devices = SimpleNamespace(returncode=0, stdout=json.dumps({"keyboards": [
            {"layout": "us,ara", "variant": variant, "active_keymap": active}]}))
        with patch.dict(os.environ, env, clear=True), \
             patch.object(insert, "die_with_parent"), \
             patch.object(insert, "focused_window", return_value={"address": "x"}), \
             patch.object(insert, "system_binary", side_effect=lambda n: "/usr/bin/" + n), \
             patch.object(insert.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(secret))), \
             patch.object(insert.subprocess, "run", side_effect=[devices,
                 SimpleNamespace(returncode=0)]) as run, \
             patch.object(insert.subprocess, "Popen") as popen, \
             patch.object(insert, "reap") as reap, \
             patch.object(insert.time, "sleep"):
            popen.return_value.poll.return_value = None
            result = insert.main()
            if popen.called:
                reap.assert_called_once_with(popen.return_value, 0)
                popen.return_value.stdin.close.assert_called_once()
            return result, run.call_args_list, popen.call_count

    def test_active_us_with_secondary_arabic_uses_only_stdin(self):
        result, calls, copies = self.run_insert()
        self.assertEqual(result, 0)
        self.assertEqual(copies, 0)
        self.assertEqual(calls[-1].args[0], ["/usr/bin/wtype", "-"])
        self.assertEqual(calls[-1].kwargs["input"], b"aB3!")

    def test_fallback_opt_in_still_prefers_direct_stdin(self):
        result, calls, copies = self.run_insert(fallback="1")
        self.assertEqual(result, 0)
        self.assertEqual(copies, 0)
        self.assertEqual(calls[-1].args[0], ["/usr/bin/wtype", "-"])

    def test_controls_are_rejected_even_with_clipboard_opt_in(self):
        result, calls, copies = self.run_insert(secret=b"hello\n", fallback="1")
        self.assertNotEqual(result, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(copies, 0)

    def test_explicit_fallback_owns_clipboard_and_cleans_up(self):
        result, calls, copies = self.run_insert(active="Arabic", fallback="1")
        self.assertEqual(result, 0)
        self.assertEqual(copies, 1)
        self.assertEqual(calls[-1].args[0],
                         ["/usr/bin/wtype", "-M", "shift", "-k", "Insert", "-m", "shift"])
        self.assertNotIn(b"aB3!", calls[-1].args[0])

    def test_active_arabic_is_rejected_without_any_input(self):
        result, calls, copies = self.run_insert(active="Arabic")
        self.assertNotEqual(result, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(copies, 0)

    def test_control_unicode_and_variant_are_rejected(self):
        for kwargs in ({"secret": b"hello\n"}, {"secret": "é".encode()},
                       {"variant": "dvorak"}):
            with self.subTest(kwargs=kwargs):
                result, calls, copies = self.run_insert(**kwargs)
                self.assertNotEqual(result, 0)
                self.assertEqual(len(calls), 1)
                self.assertEqual(copies, 0)


if __name__ == "__main__":
    unittest.main()
