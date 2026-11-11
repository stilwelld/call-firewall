import unittest
import tempfile
from pathlib import Path
from call_firewall.database import Database

class TestDatabase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_firewall.db"
        self.db = Database(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_default_seed_rules(self):
        rules = self.db.get_rules()
        self.assertGreater(len(rules), 0)
        # Check spam keyword is present
        patterns = [r['pattern'] for r in rules]
        self.assertIn("SPAM", patterns)

    def test_add_and_delete_rule(self):
        rule_id = self.db.add_rule(
            rule_type="BLACKLIST",
            pattern_type="EXACT",
            pattern="8005551234",
            notes="Known scammer"
        )
        self.assertGreater(rule_id, 0)

        rules = self.db.get_rules(rule_type="BLACKLIST")
        matched = [r for r in rules if r['id'] == rule_id]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]['pattern'], "8005551234")

        # Toggle rule
        self.db.toggle_rule(rule_id)
        rule_updated = [r for r in self.db.get_rules() if r['id'] == rule_id][0]
        self.assertEqual(rule_updated['enabled'], 0)

        # Delete rule
        deleted = self.db.delete_rule(rule_id)
        self.assertTrue(deleted)
        remaining = [r for r in self.db.get_rules() if r['id'] == rule_id]
        self.assertEqual(len(remaining), 0)

    def test_log_call_and_stats(self):
        # Log a blocked call
        self.db.log_call(
            caller_number="8005550000",
            caller_name="ROBOCALL",
            disposition="BLOCKED",
            reason="Blacklist Keyword",
            ring_count=1
        )
        # Log an allowed call
        self.db.log_call(
            caller_number="2125551111",
            caller_name="LEGIT",
            disposition="ALLOWED",
            reason="Default allowed",
            ring_count=3
        )

        logs, total = self.db.get_call_logs(limit=10)
        self.assertEqual(total, 2)
        self.assertEqual(len(logs), 2)

        stats = self.db.get_statistics()
        self.assertEqual(stats['total_calls'], 2)
        self.assertEqual(stats['blocked_calls'], 1)
        self.assertEqual(stats['allowed_calls'], 1)
        self.assertEqual(stats['block_rate'], 50.0)

    def test_contacts_crud(self):
        cid = self.db.add_contact("Dr. Smith", "2125559999", "Family Doctor")
        self.assertGreater(cid, 0)

        contact = self.db.find_contact_by_number("2125559999")
        self.assertIsNotNone(contact)
        self.assertEqual(contact['name'], "Dr. Smith")

        # Number format variations (e.g. 1-212-555-9999 or (212) 555-9999)
        contact2 = self.db.find_contact_by_number("1-212-555-9999")
        self.assertIsNotNone(contact2)
        self.assertEqual(contact2['name'], "Dr. Smith")

        self.db.delete_contact(cid)
        self.assertIsNone(self.db.find_contact_by_number("2125559999"))

if __name__ == "__main__":
    unittest.main()
