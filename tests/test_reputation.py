import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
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

    def test_shouldianswer_html_parsing_negative(self):
        mock_html = """
        <div class="scoreContainer">
          <div class="score negative"></div>
        </div>
        <div class="number">
          +1 888-555-1212
          <span style="color:#000">NEGATIVE TELEMARKETER</span>
        </div>
        <div class="infox">
          Phone number <strong>8885551212</strong> has negative rating.
          <strong>39</strong> users rated it as <strong>negative</strong> and
          <strong>2</strong> users as <strong>neutral</strong>.
          This phone number is mostly categorized as
          <span class='paired-text'><strong>Telemarketer</strong> (12 times)</span>.
        </div>
        """
        parsed = self.svc._parse_shouldianswer_html("8885551212", mock_html)
        self.assertEqual(parsed.score, 10)
        self.assertEqual(parsed.risk_level, "HIGH_RISK")
        self.assertEqual(parsed.caller_type, "Telemarketer")
        self.assertEqual(parsed.provider, "shouldianswer_open")
        self.assertIn("39 negative", parsed.details)

    def test_shouldianswer_html_parsing_neutral_positive_and_unreported(self):
        neutral_html = """
        <div class="scoreContainer"><div class="score neutral"></div></div>
        <div class="infox">
          <strong>3</strong> users rated it as <strong>positive</strong> and
          <strong>3</strong> users as <strong>negative</strong>.
          This phone number is mostly categorized as <strong>Company</strong> (1 times).
        </div>
        """
        parsed_neu = self.svc._parse_shouldianswer_html("8005550199", neutral_html)
        self.assertEqual(parsed_neu.score, 4)
        self.assertEqual(parsed_neu.risk_level, "NEUTRAL")
        self.assertEqual(parsed_neu.caller_type, "Company")

        positive_html = """
        <div class="scoreContainer"><div class="score positive"></div></div>
        <div class="infox">
          <strong>18</strong> users rated it as <strong>positive</strong> and
          <strong>4</strong> users as <strong>negative</strong>.
          This phone number is mostly categorized as <strong>Company</strong> (14 times).
        </div>
        """
        parsed_pos = self.svc._parse_shouldianswer_html("8004444444", positive_html)
        self.assertEqual(parsed_pos.score, 1)
        self.assertEqual(parsed_pos.risk_level, "CLEAN")

        unreported_html = """
        <div class="scoreContainer"><div class="score unknown"></div></div>
        <div class="infox">
          This phone number has no rating because we have no users reviews.
        </div>
        """
        parsed_unk = self.svc._parse_shouldianswer_html("8004664411", unreported_html)
        self.assertEqual(parsed_unk.score, 1)
        self.assertEqual(parsed_unk.risk_level, "CLEAN")
        self.assertEqual(parsed_unk.caller_type, "Unreported")

        broken_html = "<html><body>Access Denied</body></html>"
        parsed_broken = self.svc._parse_shouldianswer_html("8004664411", broken_html)
        self.assertEqual(parsed_broken.score, 0)
        self.assertEqual(parsed_broken.risk_level, "UNKNOWN")

    def test_open_reputation_uses_shouldianswer_and_caches(self):
        mock_html = """
        <div class="scoreContainer"><div class="score negative"></div></div>
        <div class="infox">
          <strong>12</strong> users rated it as <strong>negative</strong>.
          This phone number is mostly categorized as <strong>Scam call</strong> (8 times).
        </div>
        """
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = mock_html.encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp

        with patch("urllib.request.urlopen", return_value=mock_resp) as mock_open:
            res = self.svc.lookup("8885551212")
            self.assertEqual(mock_open.call_count, 1)
            self.assertIn("shouldianswer.com", mock_open.call_args[0][0].full_url)
            self.assertEqual(res.score, 10)
            self.assertEqual(res.risk_level, "HIGH_RISK")
            self.assertEqual(res.caller_type, "Scam call")
            self.assertFalse(res.cached)

            # Second lookup should hit SQLite cache
            res_cached = self.svc.lookup("8885551212")
            self.assertTrue(res_cached.cached)
            self.assertEqual(mock_open.call_count, 1)

if __name__ == "__main__":
    unittest.main()
