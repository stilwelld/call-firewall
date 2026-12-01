"""
Web Dashboard Server and API for PiCallFirewall.
Uses Python's built-in ThreadingHTTPServer with real-time Server-Sent Events (SSE).
Zero external web framework dependencies needed!
"""

import os
import json
import time
import queue
import logging
import mimetypes
import threading
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from typing import Optional, Dict, Any, List

from call_firewall.config import AppConfig
from call_firewall.database import Database
from call_firewall.firewall import CallFirewall, FirewallDecision
from call_firewall.modem import BaseModem, RealModem, MockModem, auto_detect_modem_port
from call_firewall.notifications import NotificationService
from call_firewall.reputation import SpamReputationService

logger = logging.getLogger("call_firewall.server")


class EventBroadcaster:
    """Manages active Server-Sent Event (SSE) client subscriptions."""

    def __init__(self):
        self.subscribers: List[queue.Queue] = []
        self._lock = threading.Lock()

    def subscribe(self) -> queue.Queue:
        q = queue.Queue(maxsize=100)
        with self._lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue):
        with self._lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def broadcast(self, event_type: str, data: Any):
        msg = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
        with self._lock:
            dead_queues = []
            for q in self.subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead_queues.append(q)
            for q in dead_queues:
                self.subscribers.remove(q)


class AppState:
    """Singleton application state holding references to all services."""

    def __init__(self, config: AppConfig):
        self.config = config
        self.config.ensure_directories()
        self.db = Database(self.config.db_path)

        # Initialize Spam Reputation Service
        lookup_enabled = self.db.get_setting("enable_online_spam_lookup", str(self.config.enable_online_spam_lookup)).lower() == 'true'
        threshold = int(self.db.get_setting("spam_score_threshold", str(self.config.spam_score_threshold)))
        provider = self.db.get_setting("lookup_provider", self.config.lookup_provider)
        api_key = self.db.get_setting("lookup_api_key", self.config.lookup_api_key or "")
        custom_url = self.db.get_setting("lookup_custom_url", self.config.lookup_custom_url or "")

        self.reputation = SpamReputationService(
            db=self.db,
            enabled=lookup_enabled,
            threshold=threshold,
            provider=provider,
            api_key=api_key,
            custom_url=custom_url
        )

        self.firewall = CallFirewall(self.db, self.config, reputation_service=self.reputation)
        self.broadcaster = EventBroadcaster()
        self.notifications = NotificationService(
            webhook_url=self.config.webhook_url,
            telegram_token=self.config.telegram_token,
            telegram_chat_id=self.config.telegram_chat_id
        )

        self.modem: Optional[BaseModem] = None
        self.active_ring: Optional[Dict[str, Any]] = None
        self.raw_logs_history: List[str] = []
        self._history_lock = threading.Lock()

        # Initialize Modem
        self.init_modem(use_mock=self.config.mock_mode)

    def init_modem(self, use_mock: bool = False):
        """Initializes or swaps between RealModem and MockModem."""
        if self.modem:
            try:
                self.modem.stop()
            except Exception:
                pass

        if use_mock:
            self.modem = MockModem()
        else:
            port = self.db.get_setting("modem_port", self.config.modem_port)
            baud = int(self.db.get_setting("modem_baudrate", str(self.config.modem_baudrate)))
            cid_cmd = self.db.get_setting("cid_command", self.config.cid_command)

            # Check if port is detected or fallback to mock if no device and AUTO
            detected = auto_detect_modem_port()
            if port == "AUTO" and not detected:
                logger.warning("No physical USB modem found during startup. Falling back to MockModem.")
                self.modem = MockModem()
            else:
                self.modem = RealModem(port=port, baudrate=baud, cid_command=cid_cmd)

        self.modem.on_ring = self._on_modem_ring
        self.modem.on_caller_id = self._on_modem_caller_id
        self.modem.on_call_ended = self._on_modem_call_ended
        self.modem.on_status_change = self._on_modem_status_change
        self.modem.on_raw_log = self._on_modem_raw_log

        self.modem.start()

    def _on_modem_ring(self, ring_count: int):
        self.active_ring = {"ring_count": ring_count, "timestamp": time.time()}
        self.broadcaster.broadcast("ring", {"ring_count": ring_count})

    def _on_modem_caller_id(self, number: str, name: str, raw_data: str):
        logger.info(f"Incoming call received: Number='{number}', Name='{name}'")
        decision = self.firewall.evaluate(number, name)
        hangup_delay = float(self.db.get_setting("hangup_delay_sec", str(self.config.hangup_delay_sec)))

        # If blocked, drop the line immediately!
        if decision.should_hangup:
            logger.warning(f"BLOCKED SPAM CALL: {number} ({name}) - Reason: {decision.reason}")
            self.modem.hangup(delay_sec=hangup_delay)

        # Log to Database
        rings = self.active_ring.get("ring_count", 1) if self.active_ring else 1
        log_id = self.db.log_call(
            caller_number=number,
            caller_name=name,
            disposition=decision.disposition,
            reason=decision.reason,
            matched_rule_id=decision.matched_rule_id,
            ring_count=rings,
            spam_score=decision.spam_score,
            spam_risk=decision.spam_risk,
            raw_data=raw_data
        )

        event_payload = {
            "id": log_id,
            "caller_number": number,
            "caller_name": name,
            "disposition": decision.disposition,
            "reason": decision.reason,
            "matched_rule_id": decision.matched_rule_id,
            "rings": rings,
            "spam_score": decision.spam_score,
            "spam_risk": decision.spam_risk,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }

        self.broadcaster.broadcast("call_decision", event_payload)
        self.broadcaster.broadcast("stats_update", self.db.get_statistics())

        # Notify via Webhook/Telegram
        self.notifications.notify_call(number, name, decision.disposition, decision.reason)

    def _on_modem_call_ended(self, call_info: Dict[str, Any]):
        self.active_ring = None
        self.broadcaster.broadcast("call_ended", {})

    def _on_modem_status_change(self, status: str, detail: str):
        self.broadcaster.broadcast("modem_status", {
            "status": status,
            "detail": detail,
            "port": getattr(self.modem, "port_name", "UNKNOWN"),
            "is_mock": isinstance(self.modem, MockModem)
        })

    def _on_modem_raw_log(self, line: str):
        entry = f"[{time.strftime('%H:%M:%S')}] {line}"
        with self._history_lock:
            self.raw_logs_history.append(entry)
            if len(self.raw_logs_history) > 200:
                self.raw_logs_history.pop(0)
        self.broadcaster.broadcast("raw_log", {"entry": entry})


class FirewallRequestHandler(BaseHTTPRequestHandler):
    """Handles HTTP API endpoints, Server-Sent Events, and static web UI files."""

    server_app_state: AppState  # Injected during server instantiation

    def log_message(self, format, *args):
        # Silence default standard library HTTP access logging for cleanliness
        pass

    def _send_json(self, status_code: int, data: Any):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _send_error(self, status_code: int, message: str):
        self._send_json(status_code, {"error": message, "success": False})

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        state = self.server_app_state

        # Server-Sent Events Stream Endpoint
        if path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

            q = state.broadcaster.subscribe()
            try:
                # Send initial greeting/status
                initial = {
                    "event": "connected",
                    "status": state.modem.status if state.modem else "DISCONNECTED",
                    "port": getattr(state.modem, "port_name", "UNKNOWN"),
                    "is_mock": isinstance(state.modem, MockModem),
                    "stats": state.db.get_statistics()
                }
                self.wfile.write(f"event: init\ndata: {json.dumps(initial)}\n\n".encode("utf-8"))
                self.wfile.flush()

                while True:
                    try:
                        msg = q.get(timeout=15.0)
                        self.wfile.write(msg.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        # Keepalive ping
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                state.broadcaster.unsubscribe(q)
            return

        # API Endpoints
        if path == "/api/status":
            detected_port = auto_detect_modem_port()
            self._send_json(200, {
                "status": state.modem.status if state.modem else "DISCONNECTED",
                "port": getattr(state.modem, "port_name", "UNKNOWN"),
                "is_off_hook": getattr(state.modem, "is_off_hook", False),
                "is_mock": isinstance(state.modem, MockModem),
                "detected_port": detected_port,
                "active_ring": state.active_ring
            })
            return

        elif path == "/api/stats":
            self._send_json(200, state.db.get_statistics())
            return

        elif path == "/api/logs":
            limit = int(query.get("limit", [100])[0])
            offset = int(query.get("offset", [0])[0])
            disp = query.get("disposition", [None])[0]
            search = query.get("search", [None])[0]
            logs, total = state.db.get_call_logs(limit=limit, offset=offset, disposition=disp, search=search)
            self._send_json(200, {"logs": logs, "total": total})
            return

        elif path == "/api/rules":
            rule_type = query.get("type", [None])[0]
            rules = state.db.get_rules(rule_type=rule_type)
            self._send_json(200, {"rules": rules})
            return

        elif path == "/api/contacts":
            contacts = state.db.get_contacts()
            self._send_json(200, {"contacts": contacts})
            return

        elif path == "/api/lookup":
            number = query.get("number", [""])[0]
            refresh = query.get("refresh", ["false"])[0].lower() == "true"
            if not number:
                self._send_error(400, "Phone number parameter required")
                return
            result = state.reputation.lookup(number, force_refresh=refresh)
            self._send_json(200, result.to_dict())
            return

        elif path == "/api/settings":
            settings = state.db.get_all_settings()
            # Include default values if not explicitly set in DB
            defaults = {
                "modem_port": state.config.modem_port,
                "modem_baudrate": str(state.config.modem_baudrate),
                "cid_command": state.config.cid_command,
                "hangup_delay_sec": str(state.config.hangup_delay_sec),
                "block_anonymous": str(state.config.block_anonymous).lower(),
                "block_spoofed_nanp": str(state.config.block_spoofed_nanp).lower(),
                "block_short_numbers": str(state.config.block_short_numbers).lower(),
                "strict_whitelist_only": str(state.config.strict_whitelist_only).lower(),
                "home_exchange_prefix": state.config.home_exchange_prefix or "",
                "block_neighbor_spoof": str(state.config.block_neighbor_spoof).lower(),
                "enable_online_spam_lookup": str(state.config.enable_online_spam_lookup).lower(),
                "spam_score_threshold": str(state.config.spam_score_threshold),
                "lookup_provider": state.config.lookup_provider,
                "lookup_api_key": state.config.lookup_api_key or "",
                "lookup_custom_url": state.config.lookup_custom_url or "",
                "webhook_url": state.config.webhook_url or "",
                "telegram_token": state.config.telegram_token or "",
                "telegram_chat_id": state.config.telegram_chat_id or ""
            }
            defaults.update(settings)
            self._send_json(200, defaults)
            return

        elif path == "/api/raw_logs":
            with state._history_lock:
                self._send_json(200, {"logs": list(state.raw_logs_history)})
            return

        # Static file delivery
        self._serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        state = self.server_app_state

        try:
            body = self._read_json_body()
        except Exception as e:
            self._send_error(400, f"Invalid JSON body: {e}")
            return

        # Add Rule
        if path == "/api/rules":
            rule_type = body.get("rule_type", "BLACKLIST")
            pattern_type = body.get("pattern_type", "EXACT")
            pattern = body.get("pattern", "")
            notes = body.get("notes", "")

            if not pattern:
                self._send_error(400, "Rule pattern is required")
                return

            rule_id = state.db.add_rule(rule_type, pattern_type, pattern, notes)
            self._send_json(201, {"success": True, "rule_id": rule_id})
            return

        # Toggle Rule
        elif path.startswith("/api/rules/") and path.endswith("/toggle"):
            rule_id = int(path.split("/")[3])
            state.db.toggle_rule(rule_id)
            self._send_json(200, {"success": True})
            return

        # Add Contact
        elif path == "/api/contacts":
            name = body.get("name", "")
            phone = body.get("phone_number", "")
            notes = body.get("notes", "")

            if not name or not phone:
                self._send_error(400, "Name and phone number are required")
                return

            contact_id = state.db.add_contact(name, phone, notes)
            self._send_json(201, {"success": True, "contact_id": contact_id})
            return

        # Update Settings
        elif path == "/api/settings":
            for k, v in body.items():
                state.db.set_setting(k, str(v))
            # Update live notification config
            state.notifications.update_config(
                webhook_url=body.get("webhook_url"),
                telegram_token=body.get("telegram_token"),
                telegram_chat_id=body.get("telegram_chat_id")
            )
            # Update live reputation service config
            state.reputation.update_config(
                enabled=(str(body["enable_online_spam_lookup"]).lower() == "true") if "enable_online_spam_lookup" in body else None,
                threshold=int(body["spam_score_threshold"]) if str(body.get("spam_score_threshold", "")).isdigit() else None,
                provider=body.get("lookup_provider"),
                api_key=body.get("lookup_api_key"),
                custom_url=body.get("lookup_custom_url")
            )
            self._send_json(200, {"success": True})
            return

        # Send Manual AT Command
        elif path == "/api/modem/command":
            cmd = body.get("command", "")
            if not cmd:
                self._send_error(400, "Command required")
                return
            if not state.modem:
                self._send_error(500, "Modem not initialized")
                return
            resp = state.modem.send_at_command(cmd)
            self._send_json(200, {"command": cmd, "response": resp})
            return

        # Manual Hangup Line
        elif path == "/api/modem/hangup":
            if state.modem:
                state.modem.hangup(delay_sec=0.5)
            self._send_json(200, {"success": True})
            return

        # Toggle Mock vs Real Modem Mode
        elif path == "/api/modem/mode":
            use_mock = bool(body.get("mock", True))
            state.init_modem(use_mock=use_mock)
            self._send_json(200, {
                "success": True,
                "is_mock": isinstance(state.modem, MockModem),
                "status": state.modem.status
            })
            return

        # Simulate Incoming Call (for testing rules and UI without landline)
        elif path == "/api/simulate":
            number = body.get("number", "8005551234")
            name = body.get("name", "SPAMMER TELEMARKETER")

            if isinstance(state.modem, MockModem):
                state.modem.simulate_incoming_call(number, name)
            else:
                # Trigger callback directly if using real modem
                threading.Thread(target=state._on_modem_caller_id, args=(number, name, "SIMULATED_TEST"), daemon=True).start()

            self._send_json(200, {"success": True, "message": f"Simulated call triggered: {number} ({name})"})
            return

        self._send_error(404, "Endpoint not found")

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        state = self.server_app_state

        if path.startswith("/api/rules/"):
            rule_id = int(path.split("/")[3])
            success = state.db.delete_rule(rule_id)
            self._send_json(200, {"success": success})
            return

        elif path.startswith("/api/contacts/"):
            contact_id = int(path.split("/")[3])
            success = state.db.delete_contact(contact_id)
            self._send_json(200, {"success": success})
            return

        elif path == "/api/logs":
            state.db.clear_call_logs()
            self._send_json(200, {"success": True})
            return

        self._send_error(404, "Endpoint not found")

    def _serve_static(self, path: str):
        static_dir = Path(__file__).parent / "static"
        clean_path = path.lstrip("/") or "index.html"
        file_path = (static_dir / clean_path).resolve()

        # Prevent directory traversal
        if not str(file_path).startswith(str(static_dir.resolve())):
            self._send_error(403, "Forbidden")
            return

        if not file_path.exists() or file_path.is_dir():
            file_path = static_dir / "index.html"

        if not file_path.exists():
            self._send_error(404, "Static file not found")
            return

        mime_type, _ = mimetypes.guess_type(str(file_path))
        mime_type = mime_type or "application/octet-stream"

        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", f"{mime_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self._send_error(500, f"Error reading file: {e}")


def run_server(config: AppConfig) -> ThreadingHTTPServer:
    """Starts the HTTP server with AppState."""
    app_state = AppState(config)
    FirewallRequestHandler.server_app_state = app_state

    server = ThreadingHTTPServer((config.web_host, config.web_port), FirewallRequestHandler)
    logger.info(f"PiCallFirewall Web Dashboard running at http://{config.web_host}:{config.web_port}")
    return server
