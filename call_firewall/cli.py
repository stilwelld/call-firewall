"""
Command-Line Interface (CLI) for PiCallFirewall.
Provides commands to run the server, probe modems, manage rules, and view logs.
"""

import sys
import time
import argparse
import logging
from pathlib import Path

from call_firewall.config import AppConfig, DEFAULT_DATA_DIR, DEFAULT_DB_PATH
from call_firewall.database import Database
from call_firewall.modem import auto_detect_modem_port, RealModem
from call_firewall.server import run_server

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("call_firewall")


def cmd_run(args):
    """Start the CallFirewall background daemon and web dashboard."""
    config = AppConfig(
        data_dir=Path(args.data_dir),
        db_path=Path(args.db_path) if args.db_path else Path(args.data_dir) / "firewall.db",
        modem_port=args.port,
        modem_baudrate=args.baud,
        web_host=args.host,
        web_port=args.web_port,
        mock_mode=args.mock
    )
    server = run_server(config)
    print("=" * 60)
    print(" 🛡️  PiCallFirewall - Spam Call Blocker Active")
    print(f" 🌐 Dashboard: http://localhost:{config.web_port}")
    print(f" 🔌 Modem Port: {config.modem_port} ({'Mock Mode' if config.mock_mode else 'Hardware Mode'})")
    print(f" 💾 Database: {config.db_path}")
    print(" Press Ctrl+C to stop.")
    print("=" * 60)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping PiCallFirewall...")
        server.server_close()
        sys.exit(0)


def cmd_probe(args):
    """Detect USB phone modems and probe AT Caller ID capabilities."""
    print("🔍 Scanning for USB phone modems...")
    detected = auto_detect_modem_port()
    if not detected:
        print("❌ No USB phone modem automatically detected.")
        print("💡 Tips:")
        print("   1. Check 'lsusb' or 'dmesg | grep tty' on Raspberry Pi.")
        print("   2. Typical modem ports: /dev/ttyACM0 or /dev/ttyUSB0.")
        print("   3. Ensure user has dialout permission: sudo usermod -a -G dialout $USER")
        return

    print(f"✅ Found candidate modem port: {detected}")
    print("Testing serial connection and AT command response...")

    modem = RealModem(port=detected, baudrate=args.baud)
    try:
        import serial
        s = serial.Serial(detected, args.baud, timeout=1.5)
        time.sleep(0.5)

        # Test ATZ
        s.write(b"ATZ\r")
        resp = s.read_all().decode("ascii", errors="ignore")
        print(f"ATZ Reset Response: {resp.strip() or 'OK'}")

        # Test ATI (Identification)
        s.write(b"ATI\r")
        time.sleep(0.3)
        ident = s.read_all().decode("ascii", errors="ignore")
        print(f"Modem Identity (ATI):\n{ident.strip()}")

        # Test Caller ID Support
        print("\nTesting Caller ID (CID) commands:")
        for cmd in ("AT+VCID=1", "AT#CID=1", "AT+VCID=2", "AT%CCID=1"):
            s.write(f"{cmd}\r".encode("ascii"))
            time.sleep(0.3)
            cid_resp = s.read_all().decode("ascii", errors="ignore")
            status = "✅ Supported!" if "OK" in cid_resp else "❌ Error"
            print(f"  {cmd:12} -> {status} ({cid_resp.strip()})")

        s.close()
        print("\n🎉 Modem probe complete! Your modem is ready to block spam.")
    except Exception as e:
        print(f"❌ Error communicating with modem on {detected}: {e}")


def cmd_block(args):
    """Add a number or pattern to the blacklist."""
    db = Database(Path(args.db_path))
    pattern = args.pattern.strip()
    ptype = "EXACT"
    if "*" in pattern:
        ptype = "PREFIX"
        pattern = pattern.replace("*", "")
    elif any(c in pattern for c in r"^$[]()+"):
        ptype = "REGEX"

    rule_id = db.add_rule(
        rule_type="BLACKLIST",
        pattern_type=ptype,
        pattern=pattern,
        notes=args.notes or "Added via CLI"
    )
    print(f"🛑 Blacklist rule #{rule_id} created: [{ptype}] '{pattern}'")


def cmd_allow(args):
    """Add a number or pattern to the whitelist."""
    db = Database(Path(args.db_path))
    pattern = args.pattern.strip()
    ptype = "EXACT"
    if "*" in pattern:
        ptype = "PREFIX"
        pattern = pattern.replace("*", "")

    rule_id = db.add_rule(
        rule_type="WHITELIST",
        pattern_type=ptype,
        pattern=pattern,
        notes=args.notes or "Added via CLI"
    )
    print(f"✅ Whitelist rule #{rule_id} created: [{ptype}] '{pattern}'")


def cmd_logs(args):
    """Display recent call logs."""
    db = Database(Path(args.db_path))
    logs, total = db.get_call_logs(limit=args.limit)
    print(f"\n📞 Recent Call History (Total: {total}):")
    print(f"{'TIME':19} | {'DISPOSITION':12} | {'CALLER NUMBER':16} | {'CALLER NAME':20} | {'REASON'}")
    print("-" * 95)
    for l in logs:
        disp_icon = "🛑 BLOCKED" if l['disposition'] == "BLOCKED" else "📞 ALLOWED"
        print(f"{l['timestamp']:19} | {disp_icon:12} | {l['caller_number']:16} | {l['caller_name'][:20]:20} | {l['reason']}")
    print("-" * 95)


def cmd_test_call(args):
    """Simulate an incoming telephone call to test firewall rules."""
    import urllib.request
    import json
    url = f"http://localhost:{args.web_port}/api/simulate"
    payload = json.dumps({"number": args.number, "name": args.name}).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            print(f"🎯 Test call sent to running server: {args.number} ('{args.name}')")
            print(f"Response: {data}")
    except Exception as e:
        print(f"⚠️ Could not reach running server at {url}. Make sure PiCallFirewall is running (`python3 -m call_firewall run`)")


def cmd_lookup(args):
    """Lookup phone number on spam verification websites and report reputation."""
    db = Database(Path(args.db_path))
    from call_firewall.reputation import SpamReputationService
    svc = SpamReputationService(db)
    print(f"\n🔍 Querying Spam Verification Services for '{args.number}'...")
    res = svc.lookup(args.number, timeout=args.timeout, force_refresh=args.refresh)

    risk_badge = "🟢 CLEAN / SAFE"
    if res.risk_level == "HIGH_RISK":
        risk_badge = "🔴 HIGH SPAM RISK"
    elif res.risk_level == "SUSPICIOUS":
        risk_badge = "🟡 SUSPICIOUS"
    elif res.risk_level == "NEUTRAL":
        risk_badge = "⚪ NEUTRAL"
    elif res.risk_level == "UNKNOWN":
        risk_badge = "❓ UNKNOWN"

    print("=" * 65)
    print(f" 📞 Number:     {res.number} (clean: {res.clean_number})")
    print(f" 🛡️ Reputation: {risk_badge}")
    print(f" 📊 Spam Score: {res.score}/10")
    print(f" 🏷️ Category:   {res.caller_type}")
    print(f" ℹ️ Details:    {res.details}")
    print(f" 💾 Source:     {'Local SQLite Cache' if res.cached else res.provider}")
    print("-" * 65)
    print(" 🌐 Spam Verification Websites (Direct Links):")
    for name, url in res.web_links.items():
        print(f"   • {name:14} : {url}")
    print("=" * 65 + "\n")


def main():
    parser = argparse.ArgumentParser(
        prog="call_firewall",
        description="PiCallFirewall: Raspberry Pi USB Phone Modem Spam Call Blocker"
    )
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR), help="Data directory path")
    parser.add_argument("--db-path", default=str(DEFAULT_DB_PATH), help="SQLite database file path")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Command: run (daemon + web dashboard)
    p_run = subparsers.add_parser("run", help="Start the call firewall daemon and web dashboard")
    p_run.add_argument("--port", default="AUTO", help="Modem serial port (e.g. /dev/ttyACM0 or AUTO)")
    p_run.add_argument("--baud", type=int, default=115200, help="Modem baud rate (default: 115200)")
    p_run.add_argument("--host", default="0.0.0.0", help="Web dashboard host (default: 0.0.0.0)")
    p_run.add_argument("--web-port", type=int, default=8080, help="Web dashboard port (default: 8080)")
    p_run.add_argument("--mock", action="store_true", help="Run with virtual modem simulator (no hardware needed)")

    # Command: probe
    p_probe = subparsers.add_parser("probe", help="Auto-detect USB modems and probe Caller ID capabilities")
    p_probe.add_argument("--baud", type=int, default=115200, help="Modem baud rate (default: 115200)")

    # Command: block
    p_block = subparsers.add_parser("block", help="Add a number, prefix (e.g. 800*), or regex to blacklist")
    p_block.add_argument("pattern", help="Phone number or pattern to block")
    p_block.add_argument("--notes", default="", help="Note / description for rule")

    # Command: allow
    p_allow = subparsers.add_parser("allow", help="Add a number or prefix to whitelist")
    p_allow.add_argument("pattern", help="Phone number or pattern to whitelist")
    p_allow.add_argument("--notes", default="", help="Note / description for rule")

    # Command: logs
    p_logs = subparsers.add_parser("logs", help="View recent incoming calls")
    p_logs.add_argument("--limit", type=int, default=25, help="Number of records to show")

    # Command: test-call
    p_test = subparsers.add_parser("test-call", help="Simulate an incoming call on running daemon")
    p_test.add_argument("number", help="Caller number (e.g. 8005551234)")
    p_test.add_argument("name", nargs="?", default="SPAMMER TELEMARKETER", help="Caller name")
    p_test.add_argument("--web-port", type=int, default=8080, help="Web dashboard port")

    # Command: lookup (Spam verification websites lookup)
    p_lookup = subparsers.add_parser("lookup", help="Query spam verification websites for phone reputation")
    p_lookup.add_argument("number", help="Phone number to check")
    p_lookup.add_argument("--timeout", type=float, default=3.0, help="HTTP request timeout in seconds")
    p_lookup.add_argument("--refresh", action="store_true", help="Force fresh lookup, ignoring local cache")

    args = parser.parse_args()

    if not args.command or args.command == "run":
        cmd_run(args)
    elif args.command == "probe":
        cmd_probe(args)
    elif args.command == "block":
        cmd_block(args)
    elif args.command == "allow":
        cmd_allow(args)
    elif args.command == "logs":
        cmd_logs(args)
    elif args.command == "test-call":
        cmd_test_call(args)
    elif args.command == "lookup":
        cmd_lookup(args)


if __name__ == "__main__":
    main()
