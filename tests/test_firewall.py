import unittest
import tempfile
from pathlib import Path
from call_firewall.config import AppConfig
from call_firewall.database import Database
from call_firewall.firewall import CallFirewall

class TestFirewall(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_firewall.db"
        self.db = Database(self.db_path)
        self.config = AppConfig(data_dir=Path(self.temp_dir.name), db_path=self.db_path)
        self.firewall = CallFirewall(self.db, self.config)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_default_allowed_call(self):
        decision = self.firewall.evaluate("2125551234", "NORMAL CALLER")
        self.assertEqual(decision.disposition, "ALLOWED")
        self.assertFalse(decision.should_hangup)

    def test_keyword_blacklist(self):
        decision = self.firewall.evaluate("8005559999", "CAR WARRANTY SPAM")
        self.assertEqual(decision.disposition, "BLOCKED")
        self.assertTrue(decision.should_hangup)

    def test_exact_number_blacklist(self):
        self.db.add_rule("BLACKLIST", "EXACT", "8885551212", "Telemarketer")
        decision = self.firewall.evaluate("8885551212", "SOME COMPANY")
        self.assertEqual(decision.disposition, "BLOCKED")
        self.assertTrue(decision.should_hangup)

    def test_prefix_blacklist(self):
        self.db.add_rule("BLACKLIST", "PREFIX", "800", "All 800 toll free spam")
        decision = self.firewall.evaluate("8005553333", "UNKNOWN")
        self.assertEqual(decision.disposition, "BLOCKED")
        self.assertTrue(decision.should_hangup)

    def test_whitelist_priority_over_blacklist(self):
        # Even if 800 prefix is blacklisted, a whitelisted 800 number must pass
        self.db.add_rule("BLACKLIST", "PREFIX", "800", "All 800")
        self.db.add_rule("WHITELIST", "EXACT", "8005557777", "Work toll free line")

        decision = self.firewall.evaluate("8005557777", "OFFICE DISPATCH")
        self.assertEqual(decision.disposition, "WHITELISTED")
        self.assertFalse(decision.should_hangup)

    def test_vip_contact_bypass(self):
        self.db.add_contact("Mom", "9175551234", "Mom's Cell")
        decision = self.firewall.evaluate("9175551234", "WIRELESS CALLER")
        self.assertEqual(decision.disposition, "WHITELISTED")
        self.assertIn("Mom", decision.reason)
        self.assertFalse(decision.should_hangup)

    def test_anonymous_and_private_heuristic(self):
        decision_p = self.firewall.evaluate("P", "PRIVATE")
        self.assertEqual(decision_p.disposition, "BLOCKED")
        self.assertTrue(decision_p.should_hangup)

        decision_blank = self.firewall.evaluate("", "")
        self.assertEqual(decision_blank.disposition, "BLOCKED")
        self.assertTrue(decision_blank.should_hangup)

    def test_spoofed_nanp_heuristic(self):
        # Area code starting with 0 is impossible in NANP
        decision_0 = self.firewall.evaluate("0125551234", "SPOOFER")
        self.assertEqual(decision_0.disposition, "BLOCKED")
        self.assertTrue(decision_0.should_hangup)

        # Repetitive 000-000-0000
        decision_zeros = self.firewall.evaluate("0000000000", "UNKNOWN")
        self.assertEqual(decision_zeros.disposition, "BLOCKED")
        self.assertTrue(decision_zeros.should_hangup)

    def test_strict_whitelist_mode(self):
        self.db.set_setting("strict_whitelist_only", "true")
        # Regular number not in contacts or whitelist
        decision = self.firewall.evaluate("2125559876", "STRANGER")
        self.assertEqual(decision.disposition, "BLOCKED")
        self.assertTrue(decision.should_hangup)

        # Add to whitelist
        self.db.add_rule("WHITELIST", "EXACT", "2125559876", "Trusted friend")
        decision2 = self.firewall.evaluate("2125559876", "STRANGER")
        self.assertEqual(decision2.disposition, "WHITELISTED")
        self.assertFalse(decision2.should_hangup)

    def test_name_matching_whitespace_and_regex(self):
        # NAME_CONTAINS should match even if Caller ID has extra spaces
        decision_ws = self.firewall.evaluate("2125551234", "POTENTIAL   SPAM")
        self.assertEqual(decision_ws.disposition, "BLOCKED")
        self.assertTrue(decision_ws.should_hangup)

        # REGEX should match Caller ID name (case-insensitive)
        self.db.add_rule("BLACKLIST", "REGEX", r"^WARRANTY\s+DEPT", "Warranty regex")
        decision_regex = self.firewall.evaluate("2125554321", "Warranty Dept")
        self.assertEqual(decision_regex.disposition, "BLOCKED")
        self.assertTrue(decision_regex.should_hangup)

        # REGEX whitelist on name should allow
        self.db.add_rule("WHITELIST", "REGEX", r"^DR\s+SMITH$", "Doctor")
        decision_wl = self.firewall.evaluate("2125550001", "Dr Smith")
        self.assertEqual(decision_wl.disposition, "WHITELISTED")
        self.assertFalse(decision_wl.should_hangup)

    def test_online_reputation_block_and_unknown_handling(self):
        from call_firewall.reputation import SpamLookupResult

        class FakeRep:
            def __init__(self, result):
                self._result = result

            def lookup(self, number, timeout=2.0):
                return self._result

        # High risk spam from online lookup should block
        fw_spam = CallFirewall(
            self.db,
            self.config,
            reputation_service=FakeRep(
                SpamLookupResult(
                    number="8885551212",
                    clean_number="8885551212",
                    score=10,
                    risk_level="HIGH_RISK",
                    caller_type="Telemarketer",
                    details="Negative rating",
                    provider="shouldianswer_open",
                )
            ),
        )
        decision_spam = fw_spam.evaluate("8885551212", "UNKNOWN")
        self.assertEqual(decision_spam.disposition, "BLOCKED")
        self.assertTrue(decision_spam.should_hangup)
        self.assertEqual(decision_spam.spam_score, 10)
        self.assertEqual(decision_spam.spam_risk, "HIGH_RISK")

        # UNKNOWN lookup failure should allow without storing fake 0/10 clean score
        fw_unknown = CallFirewall(
            self.db,
            self.config,
            reputation_service=FakeRep(
                SpamLookupResult(
                    number="2125551234",
                    clean_number="2125551234",
                    score=0,
                    risk_level="UNKNOWN",
                    caller_type="Unknown",
                    details="Lookup failed",
                    provider="open_fallback",
                )
            ),
        )
        decision_unk = fw_unknown.evaluate("2125551234", "JOHN DOE")
        self.assertEqual(decision_unk.disposition, "ALLOWED")
        self.assertFalse(decision_unk.should_hangup)
        self.assertIsNone(decision_unk.spam_score)
        self.assertEqual(decision_unk.spam_risk, "UNKNOWN")

if __name__ == "__main__":
    unittest.main()
