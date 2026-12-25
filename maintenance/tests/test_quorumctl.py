import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "hooks"))
import quorumctl as q  # noqa: E402
from healthcheck_self_drain import decide  # noqa: E402

KEY = bytes.fromhex("ab" * 32)


def make_cfg(tmp: str, execute_enabled: bool = False) -> q.Config:
    key_file = Path(tmp) / "op.key"
    key_file.write_text(KEY.hex())
    key_file.chmod(0o600)
    return q.Config(
        bind="127.0.0.1", port=0,
        state_path=f"{tmp}/state.json", audit_path=f"{tmp}/audit.jsonl",
        execute_enabled=execute_enabled,
        principals={"operator": {"role": "operator", "key_file": str(key_file)},
                    "server-a": {"role": "member", "key_file": str(key_file)}},
        voters={"server-a": {"weight": 2, "domain": "lan"},
                "server-b": {"weight": 2, "domain": "lan"},
                "observer-remote": {"weight": 3, "domain": "remote"}},
        targets={"app": {"scope": "container", "host": "server-a",
                         "mode": "votable", "standby": ["server-b"],
                         "actuate_command": ["/bin/true"],
                         "failback_command": ["/bin/true"]},
                 "game": {"scope": "service", "host": "server-a",
                          "mode": "report-only", "standby": []}},
        rate_limit={"max_proposals_per_requester_per_hour": 50,
                    "min_seconds_between_proposals_same_target": 0})


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.core = q.Maintenance(make_cfg(self.tmp))

    def propose(self, target="app", **kw):
        code, out = self.core.propose(
            "operator", "operator",
            {"target": target, "reason": "test", **kw})
        self.assertEqual(code, 201, out)
        return out["proposal"]["id"]

    def test_weighted_majority_and_domains(self):
        pid = self.propose()
        # server-a (2) + server-b (2) = 4 > 3.5 but one domain: still voting
        self.core.vote("operator", "operator", pid,
                       {"voter": "server-a", "decision": "approve"})
        code, out = self.core.vote("operator", "operator", pid,
                                   {"voter": "server-b", "decision": "approve"})
        self.assertEqual(out["tally"]["verdict"], "voting")
        code, out = self.core.vote("operator", "operator", pid,
                                   {"voter": "observer-remote",
                                    "decision": "approve",
                                    "signature": "chunk2-sig"})
        self.assertEqual(out["tally"]["verdict"], "approved")
        self.assertEqual(out["proposal"]["state"], "active")  # dry-run gate
        self.assertTrue(out["proposal"]["dry_run"])

    def test_no_majority_holds_and_reject(self):
        pid = self.propose()
        self.core.vote("operator", "operator", pid,
                       {"voter": "observer-remote", "decision": "reject"})
        code, out = self.core.vote("operator", "operator", pid,
                                   {"voter": "server-a", "decision": "reject"})
        self.assertEqual(out["proposal"]["state"], "rejected")

    def test_duplicate_and_unregistered_votes_do_not_count(self):
        pid = self.propose()
        code, _ = self.core.vote("operator", "operator", pid,
                                 {"voter": "mallory", "decision": "approve"})
        self.assertEqual(code, 403)
        self.core.vote("operator", "operator", pid,
                       {"voter": "server-a", "decision": "approve"})
        code, out = self.core.vote("operator", "operator", pid,
                                   {"voter": "server-a", "decision": "approve"})
        self.assertEqual(out["tally"]["approve_weight"], 2)

    def test_report_only_execute_refused_and_member_execute_refused(self):
        code, _ = self.core.propose("operator", "operator",
                                    {"target": "game", "reason": "x",
                                     "execute": True})
        self.assertEqual(code, 409)
        code, _ = self.core.propose("server-a", "member",
                                    {"target": "app", "reason": "x",
                                     "execute": True})
        self.assertEqual(code, 403)
        code, _ = self.core.propose("operator", "operator",
                                    {"target": "nope", "reason": "x"})
        self.assertEqual(code, 404)

    def test_failback_is_own_vote(self):
        pid = self.propose()
        for v in ("server-a", "observer-remote"):
            self.core.vote("operator", "operator", pid,
                           {"voter": v, "decision": "approve"})
        code, out = self.core.failback("operator", "operator", pid, {})
        self.assertEqual(code, 201, out)
        self.assertEqual(out["proposal"]["kind"], "failback")
        fb = out["proposal"]["id"]
        for v in ("server-b", "observer-remote"):
            code, out = self.core.vote("operator", "operator", fb,
                                       {"voter": v, "decision": "approve"})
        self.assertEqual(out["proposal"]["state"], "completed")
        code, _ = self.core.complete("operator", "operator", pid, {})
        self.assertEqual(code, 200)

    def test_override_fencing(self):
        pid = self.propose()
        code, out = self.core.override(
            "operator", "operator",
            {"action": "force_approve", "proposal_id": pid,
             "fence_epoch": 99, "reason": "stale"})
        self.assertEqual(code, 409)
        code, out = self.core.override(
            "operator", "operator",
            {"action": "force_approve", "proposal_id": pid,
             "fence_epoch": 0, "reason": "operator call"})
        self.assertEqual(code, 200, out)
        self.assertEqual(out["epoch"], 1)
        # replay with old epoch now fenced out
        code, _ = self.core.override(
            "operator", "operator",
            {"action": "hold", "fence_epoch": 0, "reason": "replay"})
        self.assertEqual(code, 409)
        code, _ = self.core.override(
            "server-a", "member",
            {"action": "hold", "fence_epoch": 1, "reason": "not operator"})
        self.assertEqual(code, 403)

    def test_audit_chain_and_tamper(self):
        pid = self.propose()
        self.core.vote("operator", "operator", pid,
                       {"voter": "server-a", "decision": "approve"})
        path = Path(self.tmp) / "audit.jsonl"
        ok, n, _ = q.verify_audit_chain(path)
        self.assertTrue(ok)
        self.assertGreaterEqual(n, 2)
        lines = path.read_text().splitlines()
        rec = json.loads(lines[0])
        rec["target"] = "tampered"
        lines[0] = json.dumps(rec, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        ok, _, _ = q.verify_audit_chain(path)
        self.assertFalse(ok)

    def test_execute_gate(self):
        # execute_enabled=False: even execute proposal does not actuate
        pid = self.propose(execute=True)
        for v in ("server-a", "observer-remote"):
            code, out = self.core.vote("operator", "operator", pid,
                                       {"voter": v, "decision": "approve"})
        self.assertEqual(out["proposal"]["state"], "active")
        events = [r["event"] for r in self.core.store.audit_tail()]
        self.assertIn("execution_skipped", events)
        self.assertNotIn("execution_started", events)


class HttpTest(unittest.TestCase):
    def test_signed_roundtrip_replay_and_bad_sig(self):
        tmp = tempfile.mkdtemp()
        cfg = make_cfg(tmp)
        core = q.Maintenance(cfg)
        server = q.ThreadingHTTPServer(("127.0.0.1", 0), q.make_handler(core))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            client = q.Client(f"http://127.0.0.1:{port}", "operator", KEY)
            code, out = client.call("GET", "/api/v1/status")
            self.assertEqual(code, 200, out)
            code, out = client.call("POST", "/api/v1/proposals",
                                    {"target": "app", "reason": "http test"})
            self.assertEqual(code, 201, out)
            bad = q.Client(f"http://127.0.0.1:{port}", "operator",
                           bytes.fromhex("cd" * 32))
            code, _ = bad.call("GET", "/api/v1/status")
            self.assertEqual(code, 401)
            # replay: same nonce+signature twice
            import urllib.request
            body = b""
            ts, nonce = int(q.now()), "deadbeef"
            sig = q.sign_request(KEY, "GET", "/api/v1/status", body, ts, nonce)
            for expect in (200, 401):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/status", headers={
                        "X-Quorum-Principal": "operator",
                        "X-Quorum-Timestamp": str(ts),
                        "X-Quorum-Nonce": nonce,
                        "X-Quorum-Signature": sig})
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        self.assertEqual(r.status, expect)
                except urllib.error.HTTPError as e:
                    self.assertEqual(e.code, expect)
        finally:
            server.shutdown()

    def test_public_bind_refused(self):
        with self.assertRaises(SystemExit):
            q.Config(bind="203.0.113.10").validate()


class HealthDecideTest(unittest.TestCase):
    def test_hysteresis_cooldown_backoff(self):
        s, t = {}, 1_000_000.0
        for i in range(4):
            s, propose = decide(s, False, t + i, 5, 3600, 2)
            self.assertFalse(propose)
        s, propose = decide(s, True, t + 5, 5, 3600, 2)  # reset streak
        self.assertEqual(s["fail_streak"], 0)
        for i in range(5):
            s, propose = decide(s, False, t + 10 + i, 5, 3600, 2)
        self.assertTrue(propose)
        # immediate re-failure: cooldown (now doubled) suppresses
        for i in range(5):
            s, propose = decide(s, False, t + 100 + i, 5, 3600, 2)
        self.assertFalse(propose)
        # after doubled cooldown, proposes again; then daily cap hits
        proposed = False
        for i in range(5):
            s, propose = decide(s, False, t + 7200 + 100 + i, 5, 3600, 2)
            proposed = proposed or propose
        self.assertTrue(proposed)
        for i in range(5):
            s, propose = decide(s, False, t + 20000 + i, 5, 3600, 2)
        self.assertFalse(propose)  # max 2/day


if __name__ == "__main__":
    unittest.main()
