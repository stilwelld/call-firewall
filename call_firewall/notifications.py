"""
Notification dispatcher for PiCallFirewall.
Supports Telegram Bot, Pushover, and generic HTTP Webhooks (Home Assistant, etc.).
Runs asynchronously in daemon threads to prevent blocking modem actions.
"""

import json
import logging
import threading
import urllib.request
import urllib.parse
from datetime import datetime
from typing import Optional, Dict, Any

logger = logging.getLogger("call_firewall.notifications")


class NotificationService:
    def __init__(self, webhook_url: Optional[str] = None,
                 telegram_token: Optional[str] = None,
                 telegram_chat_id: Optional[str] = None):
        self.webhook_url = webhook_url
        self.telegram_token = telegram_token
        self.telegram_chat_id = telegram_chat_id

    def update_config(self, webhook_url: Optional[str] = None,
                      telegram_token: Optional[str] = None,
                      telegram_chat_id: Optional[str] = None):
        if webhook_url is not None:
            self.webhook_url = webhook_url
        if telegram_token is not None:
            self.telegram_token = telegram_token
        if telegram_chat_id is not None:
            self.telegram_chat_id = telegram_chat_id

    def notify_call(self, caller_number: str, caller_name: str, disposition: str, reason: str):
        """Dispatches notification in a background thread."""
        thread = threading.Thread(
            target=self._send_notifications,
            args=(caller_number, caller_name, disposition, reason),
            daemon=True
        )
        thread.start()

    def _send_notifications(self, caller_number: str, caller_name: str, disposition: str, reason: str):
        payload = {
            "event": "incoming_call",
            "caller_number": caller_number,
            "caller_name": caller_name,
            "disposition": disposition,
            "reason": reason,
            "timestamp": datetime.now().isoformat()
        }

        # 1. Generic Webhook
        if self.webhook_url and self.webhook_url.strip():
            self._post_webhook(self.webhook_url.strip(), payload)

        # 2. Telegram Bot
        if self.telegram_token and self.telegram_chat_id:
            status_icon = "🛑" if disposition == "BLOCKED" else "📞"
            msg = (
                f"{status_icon} *PiCallFirewall Alert*\n"
                f"*Status:* `{disposition}`\n"
                f"*Caller:* `{caller_name}`\n"
                f"*Number:* `{caller_number}`\n"
                f"*Reason:* {reason}"
            )
            self._send_telegram(msg)

    def _post_webhook(self, url: str, data: Dict[str, Any]):
        try:
            req_data = json.dumps(data).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={"Content-Type": "application/json", "User-Agent": "PiCallFirewall/1.0"}
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                logger.debug(f"Webhook delivered: HTTP {resp.status}")
        except Exception as e:
            logger.warning(f"Failed to post webhook to {url}: {e}")

    def _send_telegram(self, text: str):
        try:
            url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
            payload = urllib.parse.urlencode({
                "chat_id": self.telegram_chat_id,
                "text": text,
                "parse_mode": "Markdown"
            }).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"User-Agent": "PiCallFirewall/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                logger.debug(f"Telegram notification delivered: HTTP {resp.status}")
        except Exception as e:
            logger.warning(f"Failed to send Telegram message: {e}")
