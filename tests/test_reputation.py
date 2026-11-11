import unittest
import tempfile
from pathlib import Path
from call_firewall.database import Database
from call_firewall.reputation import SpamReputationService, SpamLookupResult

class TestReputationService(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_reputation.db"
        self.db = Database(self.db_path)
        self.svc = SpamReputationService(self.db)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_normalize_digits(self):
        self.assertEqual(self.svc.normalize_digits("1-800-555-0199"), "8005550199")
        self.assertEqual(self.svc.normalize_digits("+1 (212) 555-1234"), "2125551234")
        self.assertEqual(self.svc.normalize_digits("0123456789"), "0123456789")

    def test_web_links_generation(self):
        links = self.svc.generate_web_links("8005550199")
        self.assertIn("800notes", links)
        self.assertIn("ShouldIAnswer", links)
        self.assertIn("WhoCallsMe", links)
        self.assertIn("Tellows", links)
        self.assertIn("PhoneBlock", links)
        self.assertIn("Truecaller", links)

        self.assertIn("8005550199", links["800notes"])
        self.assertIn("8005550199", links["ShouldIAnswer"])

    def test_sqlite_reputation_caching(self):
        # Save a score into cache
        self.db.save_cached_reputation(
            number="8005559999",
            score=9,
            risk_level="HIGH_RISK",
            caller_type="Robocall",
            details="Frequent car warranty scam reports",
            provider="test_provider"
        )

        # Lookup should hit cache immediately without making HTTP request
        res = self.svc.lookup("8005559999")
        self.assertTrue(res.cached)
        self.assertEqual(res.score, 9)
        self.assertEqual(res.risk_level, "HIGH_RISK")
        self.assertEqual(res.caller_type, "Robocall")
        self.assertIn("800notes", res.web_links)

    def test_tellows_html_parsing(self):
        mock_html = """
        <html>
          <body>
            <div class="score">
              <img src="/img/score8.png" alt="score 8">
              <span>Tellows Score: 8</span>
            </div>
            <div>Robocall Telemarketer detected</div>
            <div>523 searches recorded</div>
          </body>
        </html>
        """
        parsed = self.svc._parse_tellows_html("8005551122", mock_html)
        self.assertEqual(parsed.score, 10) # 8 on tellows maps to 10 (HIGH_RISK)
        self.assertEqual(parsed.risk_level, "HIGH_RISK")
        self.assertIn(parsed.caller_type, ["Robocall", "Telemarketer"])
        self.assertIn("523", parsed.details)

    def test_short_number_lookup(self):
        res = self.svc.lookup("123")
        self.assertEqual(res.risk_level, "UNKNOWN")
        self.assertEqual(res.score, 0)

if __name__ == "__main__":
    unittest.main()
