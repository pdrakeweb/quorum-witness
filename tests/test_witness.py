import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("witness", ROOT / "witness.py")
witness = importlib.util.module_from_spec(spec)
sys.modules["witness"] = witness
spec.loader.exec_module(witness)

NOW = 1_000_000.0
RULES = {**witness.DEFAULT_RULES, "veto_domains": ["lan"]}


def vote(voter, domain, state, age=5):
    cls = ("observer" if voter == "oci" else
           "client" if voter in ("laptop", "desktop") else "server")
    return {"voter": voter, "domain": domain, "state": state, "ts": NOW - age,
            "class": cls, "weight": witness.CLASS_WEIGHTS[cls]}


class QuorumTests(unittest.TestCase):
    def test_single_voter_down_is_not_majority(self):
        r = witness.evaluate([vote("oci", "oci", "down")], RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])
        self.assertEqual(r["verdict"], "hold_no_quorum")

    def test_sustained_majority_down_across_domains(self):
        votes = [vote("oci", "oci", "down"), vote("laptop", "lan", "down"),
                 vote("desktop", "lan", "down"), vote("prom", "lan", "up")]
        # lan UP vote vetoes
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])
        votes[3] = vote("prom", "lan", "down")
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertTrue(r["failover_eligible"])

    def test_majority_must_be_sustained(self):
        votes = [vote("oci", "oci", "down"), vote("laptop", "lan", "down"),
                 vote("desktop", "lan", "down")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 10, "down")
        self.assertFalse(r["failover_eligible"])
        self.assertEqual(r["verdict"], "majority_down_forming")

    def test_split_vote_holds_primary(self):
        votes = [vote("oci", "oci", "down"), vote("laptop", "lan", "down"),
                 vote("desktop", "lan", "up"), vote("prom", "lan", "up")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])
        self.assertFalse(r["failback_eligible"])
        self.assertEqual(r["verdict"], "hold_no_quorum")

    def test_stale_voters_abstain(self):
        votes = [vote("oci", "oci", "down"), vote("laptop", "lan", "down"),
                 vote("desktop", "lan", "down", age=9999)]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])  # only 2 fresh

    def test_single_domain_no_quorum(self):
        votes = [vote("a", "lan", "down"), vote("b", "lan", "down"),
                 vote("c", "lan", "down")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])

    def test_failback_needs_majority_up(self):
        votes = [vote("oci", "oci", "up"), vote("laptop", "lan", "up"),
                 vote("desktop", "lan", "down")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "up")
        self.assertTrue(r["failback_eligible"])
        votes[1] = vote("laptop", "lan", "down")
        # weighted: observer up (3) still outweighs two clients down (1+1)
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "up")
        self.assertTrue(r["failback_eligible"])
        votes[2] = vote("prom", "lan", "down")  # server 2 + client 1 = 3, tie
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "up")
        self.assertFalse(r["failback_eligible"])


class SigningTests(unittest.TestCase):
    def test_sign_verify_tamper(self):
        key = "ab" * 32
        payload = {"voter": "oci", "target": "homelab", "state": "down", "ts": NOW}
        sig = witness.sign(key, payload)
        self.assertTrue(witness.verify(key, payload, sig))
        payload["state"] = "up"
        self.assertFalse(witness.verify(key, payload, sig))


class AggregatorTests(unittest.TestCase):
    def make(self):
        return witness.Aggregator({
            "voters": {"oci": {"domain": "oci", "key": "aa" * 32},
                       "laptop": {"domain": "lan", "key": "bb" * 32}},
            "targets": {"homelab": {}},
            "rules": {"min_fresh_voters": 2},
        })

    def envelope(self, voter, key, domain_claim="lan"):
        import time as _t
        payload = {"v": 1, "voter": voter, "target": "homelab", "state": "down",
                   "domain": domain_claim, "ts": _t.time(), "nonce": "n1"}
        return {"payload": payload, "signature": witness.sign(key, payload)}

    def test_domain_from_registry_not_vote(self):
        agg = self.make()
        ok, _ = agg.accept_vote(self.envelope("oci", "aa" * 32, domain_claim="lan"))
        self.assertTrue(ok)
        self.assertEqual(agg.votes["homelab"]["oci"]["domain"], "oci")

    def test_replay_and_bad_key_rejected(self):
        agg = self.make()
        env = self.envelope("oci", "aa" * 32)
        self.assertTrue(agg.accept_vote(env)[0])
        self.assertFalse(agg.accept_vote(env)[0])  # replay
        self.assertFalse(agg.accept_vote(self.envelope("laptop", "cc" * 32))[0])


if __name__ == "__main__":
    unittest.main()


class WeightedTests(unittest.TestCase):
    def wvote(self, voter, domain, state, cls):
        return {"voter": voter, "domain": domain, "state": state,
                "ts": NOW - 5, "class": cls,
                "weight": witness.CLASS_WEIGHTS[cls]}

    def test_observer_plus_server_outweighs_server_plus_client(self):
        # Dec 2026: remote observer + one server > server + client
        votes = [self.wvote("oci", "oci", "down", "observer"),
                 self.wvote("prom", "lan", "down", "server"),
                 self.wvote("adguard", "lan", "up", "server"),
                 self.wvote("laptop", "lan", "up", "client")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertEqual((r["down_weight"], r["up_weight"]), (5, 3))
        self.assertTrue(r["failover_eligible"])

    def test_server_plus_client_cannot_outweigh_observer_plus_server_up(self):
        votes = [self.wvote("oci", "oci", "up", "observer"),
                 self.wvote("prom", "lan", "up", "server"),
                 self.wvote("adguard", "lan", "down", "server"),
                 self.wvote("desktop", "lan", "down", "client")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "up")
        self.assertTrue(r["failback_eligible"])

    def test_clients_alone_cannot_form_majority_over_server(self):
        votes = [self.wvote("oci", "oci", "up", "observer"),
                 self.wvote("laptop", "lan", "down", "client"),
                 self.wvote("desktop", "lan", "down", "client")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])  # 2 down vs 3 up weight

    def test_lan_veto_still_blocks_oci_only_dark(self):
        votes = [self.wvote("oci", "oci", "down", "observer"),
                 self.wvote("laptop", "lan", "down", "client"),
                 self.wvote("desktop", "lan", "down", "client"),
                 self.wvote("prom", "lan", "up", "server")]
        r = witness.evaluate(votes, RULES, NOW, NOW - 999, "down")
        self.assertFalse(r["failover_eligible"])  # no LAN server down: veto

    def test_weight_from_registry_not_vote(self):
        agg = witness.Aggregator({
            "voters": {"laptop": {"domain": "lan", "class": "client",
                                  "key": "bb" * 32}},
            "targets": {"homelab": {}}, "rules": {}})
        import time as _t
        payload = {"v": 1, "voter": "laptop", "target": "homelab",
                   "state": "down", "weight": 99, "class": "observer",
                   "ts": _t.time(), "nonce": "w1"}
        ok, _ = agg.accept_vote({"payload": payload,
                                 "signature": witness.sign("bb" * 32, payload)})
        self.assertTrue(ok)
        self.assertEqual(agg.votes["homelab"]["laptop"]["weight"], 1)
        self.assertEqual(agg.votes["homelab"]["laptop"]["class"], "client")


class LanOnlyTests(unittest.TestCase):
    CFG = {"class": "client", "lan_only": True,
           "home_subnets": ["192.168.1.0/24"], "lan_gateway": "192.168.1.1",
           "voter": "laptop", "key": "bb" * 32,
           "targets": {"homelab": {"probes": [
               {"type": "tcp", "host": "127.0.0.1", "port": 1}]}}}

    def test_on_home_lan_source(self):
        self.assertTrue(witness.on_home_lan(self.CFG, "192.168.1.50"))
        self.assertFalse(witness.on_home_lan(self.CFG, "100.64.0.10"))  # tailnet
        self.assertFalse(witness.on_home_lan(self.CFG, "10.0.0.5"))
        self.assertFalse(witness.on_home_lan(self.CFG, None))

    def test_off_lan_client_abstains(self):
        orig = witness.on_home_lan
        witness.on_home_lan = lambda cfg, source_ip=None: False
        try:
            votes = witness.cast_votes(self.CFG)
        finally:
            witness.on_home_lan = orig
        self.assertEqual(votes[0]["payload"]["state"], "unknown")
        self.assertIn("abstaining", votes[0]["payload"]["detail"])


class DashboardTests(unittest.TestCase):
    def test_dashboard_shows_weights(self):
        html = witness.render_dashboard({"targets": {"docker-vm": {
            "verdict": "majority_up_sustained", "up_weight": 5,
            "down_weight": 3, "total_weight": 8,
            "voters": [{"voter": "oci", "class": "observer", "weight": 3,
                        "state": "up"}]}}})
        self.assertIn("observer 3, server 2, client 1", html)
        self.assertIn("up 5 / down 3 of 8", html)
