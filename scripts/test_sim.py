#!/usr/bin/env python3
"""
End-to-End Simulation Test for PiCallFirewall.
Starts server in Mock mode, performs API calls, triggers simulated spam and allowed calls,
and verifies correct firewall decisions, logs, and statistics.
"""

import sys
import time
import json
import urllib.request
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).parent.parent))

from call_firewall.config import AppConfig
from call_firewall.server import run_server

def run_e2e_test():
    print("=" * 60)
    print("🧪 Running PiCallFirewall End-to-End Test")
    print("=" * 60)

    test_dir = Path("/tmp/call_firewall_test")
    test_dir.mkdir(parents=True, exist_ok=True)
    db_file = test_dir / "test.db"
    if db_file.exists():
        db_file.unlink()

    config = AppConfig(
        data_dir=test_dir,
        db_path=db_file,
        web_port=8899,
        mock_mode=True
    )

    import threading
    server = run_server(config)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.5)

    base_url = "http://localhost:8899"

    def get(path):
        with urllib.request.urlopen(f"{base_url}{path}") as resp:
            return json.loads(resp.read().decode())

    def post(path, body):
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode())

    try:
        # 1. Verify Status
        status = get("/api/status")
        print(f"✅ Server Status: {status['status']} (is_mock: {status['is_mock']})")
        assert status['is_mock'] is True

        # 2. Add custom blacklist rule
        res_rule = post("/api/rules", {
            "rule_type": "BLACKLIST",
            "pattern_type": "PREFIX",
            "pattern": "877",
            "notes": "Block all 877 numbers"
        })
        print(f"✅ Added Blacklist Rule: #{res_rule['rule_id']}")

        # 3. Add VIP Contact
        res_contact = post("/api/contacts", {
            "name": "Grandma",
            "phone_number": "555-123-4567",
            "notes": "Family"
        })
        print(f"✅ Added VIP Contact: #{res_contact['contact_id']}")

        # 4. Trigger simulated spam call (Matched by keyword 'SPAM')
        print("\n📞 Simulating Incoming Spam Call #1 (800-555-0199, 'CAR WARRANTY SPAM')...")
        post("/api/simulate", {"number": "8005550199", "name": "CAR WARRANTY SPAM"})
        time.sleep(1.5)

        # 5. Trigger simulated spam call (Matched by custom prefix '877')
        print("📞 Simulating Incoming Spam Call #2 (877-555-4321, 'TELESERVICES')...")
        post("/api/simulate", {"number": "8775554321", "name": "TELESERVICES"})
        time.sleep(1.5)

        # 6. Trigger simulated allowed VIP call (Grandma)
        print("📞 Simulating Incoming VIP Call #3 (555-123-4567, 'WIRELESS')...")
        post("/api/simulate", {"number": "5551234567", "name": "WIRELESS"})
        time.sleep(1.5)

        # 7. Trigger simulated normal caller
        print("📞 Simulating Incoming Normal Call #4 (212-555-9876, 'ACME CORP')...")
        post("/api/simulate", {"number": "2125559876", "name": "ACME CORP"})
        time.sleep(1.5)

        # 8. Verify logs and statistics
        logs_data = get("/api/logs")
        logs = logs_data['logs']
        print(f"\n📊 Total Calls Logged: {len(logs)}")
        for l in logs:
            disp = "🛑 BLOCKED" if l['disposition'] == "BLOCKED" else "📞 ALLOWED"
            print(f"   [{disp}] {l['caller_number']:12} | {l['caller_name']:20} | Reason: {l['reason']}")

        assert len(logs) == 4
        stats = get("/api/stats")
        print(f"\n📈 Stats Summary:")
        print(f"   Total: {stats['total_calls']}, Blocked: {stats['blocked_calls']}, Allowed: {stats['allowed_calls']}, Block Rate: {stats['block_rate']}%")

        assert stats['total_calls'] == 4
        assert stats['blocked_calls'] == 2
        assert stats['allowed_calls'] == 2
        assert stats['block_rate'] == 50.0

        # 9. Test Manual AT Command execution
        cmd_res = post("/api/modem/command", {"command": "ATI"})
        print(f"\n📟 AT Command Response (ATI):\n   {cmd_res['response'].strip()}")
        assert "OK" in cmd_res['response']

        # 10. Test Online Spam Verification Lookup endpoint
        print("\n🔍 Testing /api/lookup endpoint for '8005550199'...")
        lookup_res = get("/api/lookup?number=8005550199")
        print(f"   Lookup Score: {lookup_res['score']}/10 ({lookup_res['risk_level']})")
        print(f"   Web Links generated: {list(lookup_res['web_links'].keys())}")
        assert "800notes" in lookup_res['web_links']
        assert "ShouldIAnswer" in lookup_res['web_links']
        assert "Tellows" in lookup_res['web_links']

        print("\n🎉 ALL SIMULATION & SPAM VERIFICATION TESTS PASSED PERFECTLY!\n")

    finally:
        server.shutdown()
        server.server_close()

if __name__ == "__main__":
    run_e2e_test()
