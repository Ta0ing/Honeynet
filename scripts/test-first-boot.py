"""Exercise first-boot checks without touching any network or system service."""
from pathlib import Path
import runpy
import unittest
import tempfile

check = runpy.run_path(str(Path(__file__).with_name("check-first-boot.py")))


class FirstBoot(unittest.TestCase):
    def setUp(self):
        self.node = dict(status="online", version="test", pot_revision=1, pot_applied_revision=1,
                         pot_sync_status="synced", detection_rule_count=2, detection_rule_revision=42,
                         detection_rule_digest="abc", detection_rule_status="synced",
                         health=dict(state="healthy", observed_at="2026-12-12T00:00:00Z"))
        self.pots = dict(total=5, items=[
            dict(id=name, name=name, node_id=check["NODE"], desired_status="running", actual_status="running",
                 config=dict(bind="127.0.0.1"), service_code=name, port=port)
            for name, port in check["PORTS"].items()])
        self.pipeline = dict(agent_rules=dict(rule_count=2, revision_text="42"), server_rules=dict(rule_count=3))
        self.snapshot = dict(nodes=1, coverage=dict(confirmed=1), delivery=dict(unknown=0, attention=0))

    def verify(self):
        return check["validate"](self.node, self.pots, self.pipeline, self.snapshot, "test")

    def test_ready(self):
        self.assertEqual(self.verify().year, 2026)

    def test_optional_interaction_model(self):
        def verify(caps):
            return check["validate"](dict(self.node, capabilities=caps), self.pots, self.pipeline,
                                     self.snapshot, "test", expect_decoy_model=True)
        configured = "decoy.model.configured"
        self.assertEqual(verify(["pot.http", configured]).year, 2026)
        for invalid in [None, [], configured, ["decoy.model.unconfigured"],
                        [configured, "decoy.model.invalid"], [configured, None]]:
            with self.assertRaisesRegex(RuntimeError, "unverified"):
                verify(invalid)

    def test_independent_pi_settings(self):
        verify = check["verify_model_settings"]
        off = dict(enabled=False, send_raw_packet=False, pi_enabled=False)
        local = dict(off, pi_enabled=True, pi_local_only=True, pi_configured=True)
        verify(off)
        verify(local, True)
        for status, expected in [(local, False), (off, True), (dict(local, pi_configured=False), True),
                                 (dict(local, pi_local_only=False), True), (dict(local, enabled=True), True),
                                 (dict(local, send_raw_packet=True), True), (dict(off, pi_enabled=None), False)]:
            with self.subTest(status=status, expected=expected), self.assertRaises(RuntimeError):
                verify(status, expected)

    def test_reject_partial_startup(self):
        for obj, key, wrong in [
            (self.node, "version", "old"), (self.node, "pot_applied_revision", 0),
            (self.node, "detection_rule_revision", 41), (self.node["health"], "state", "degraded"),
            (self.pipeline["server_rules"], "rule_count", 0), (self.node, "detection_rule_digest", ""),
            (self.snapshot["coverage"], "confirmed", 0), (self.snapshot["delivery"], "unknown", 1),
            (self.pots["items"][0], "actual_status", "pending"),
            (self.pots["items"][1]["config"], "bind", "0.0.0.0"),
            (self.pots["items"][2]["config"], "ai_defense", True),
            (self.pots["items"][0]["config"], "ai_interaction", True),
            (self.pots["items"][0]["config"], "ai_chat", True),
            (self.pots["items"][0]["config"], "ai_terminal", True),
        ]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                old, obj[key] = obj.get(key), wrong
                try:
                    self.verify()
                finally:
                    obj[key] = old

    def test_upgrade_checks_real_inventory(self):
        custom = dict(id="id6", name="custom", node_id=check["NODE"], desired_status="running",
                      actual_status="running", config={}, service_code="web", port=20000)
        self.pots["items"].append(custom)
        self.pots["total"] += 1
        with self.assertRaises(RuntimeError):
            self.verify()
        expected = check["inventory_digest"](self.pots)
        self.pots["items"].reverse()

        def verify():
            return check["validate"](self.node, self.pots, self.pipeline, self.snapshot, "test", expected)
        verify()
        for key, wrong in (("config", dict(bind="127.0.0.1")), ("port", 2121), ("id", "id7"),
                           ("desired_status", "stopped"), ("actual_status", "error"), ("name", "changed")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                old, custom[key] = custom[key], wrong
                try:
                    verify()
                finally:
                    custom[key] = old
        custom["config"]["ai_defense"] = True
        expected = check["inventory_digest"](self.pots)
        with self.assertRaises(RuntimeError):
            verify()

    def test_paginated_baseline_is_private_and_never_overwritten(self):
        pages = iter([dict(total=5, items=self.pots["items"][:3]), dict(total=5, items=self.pots["items"][3:])])
        pots = check["read_inventory"](lambda path: next(pages))
        digest = check["inventory_digest"](pots)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "inventory.sha256")
            check["save_baseline"](path, digest)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_text().strip(), digest)
            with self.assertRaises(FileExistsError):
                check["save_baseline"](path, digest)
        pots["items"][0]["id"] = pots["items"][1]["id"]
        with self.assertRaises(RuntimeError):
            check["inventory_digest"](pots)

    def test_reject_synced_empty_rules(self):
        self.node["detection_rule_count"] = self.pipeline["agent_rules"]["rule_count"] = 0
        with self.assertRaises(RuntimeError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
