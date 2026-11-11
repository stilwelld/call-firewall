"""
Configuration management for PiCallFirewall.
Supports loading from environment variables, configuration file, or database.
"""

import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_DATA_DIR = Path(os.environ.get("CALL_FIREWALL_DATA_DIR", Path.home() / ".call-firewall"))
DEFAULT_DB_PATH = DEFAULT_DATA_DIR / "firewall.db"

@dataclass
class AppConfig:
    # Storage
    data_dir: Path = DEFAULT_DATA_DIR
    db_path: Path = DEFAULT_DB_PATH

    # Modem Settings
    modem_port: str = "AUTO"          # "AUTO", "/dev/ttyACM0", "/dev/ttyUSB0", etc.
    modem_baudrate: int = 115200      # 115200, 57600, 19200, 9600
    cid_command: str = "AT+VCID=1"    # Formatted Caller ID (fallback: AT#CID=1)
    hangup_delay_sec: float = 0.8     # Time between pickup (ATH1) and drop (ATH0)
    mock_mode: bool = False           # If True, simulate modem without physical hardware

    # Firewall Heuristics
    block_anonymous: bool = True      # Block Private / Restricted / Withheld numbers
    block_spoofed_nanp: bool = True   # Block impossible NANP numbers (e.g. 0xx, 1xx area code)
    block_short_numbers: bool = True  # Block numbers with < 7 digits
    strict_whitelist_only: bool = False # Whitelist-only mode (all other numbers blocked)
    home_exchange_prefix: Optional[str] = None # e.g. "555-123" for neighbor spoof detection
    block_neighbor_spoof: bool = False

    # Online Spam Verification & Reputation Lookup
    enable_online_spam_lookup: bool = True # Query spam verification website on incoming calls
    spam_score_threshold: int = 7          # Block if online spam score >= threshold (scale 0-10)
    lookup_provider: str = "default"       # "default", "tellows", "custom"
    lookup_api_key: Optional[str] = None
    lookup_custom_url: Optional[str] = None

    # Notifications
    webhook_url: Optional[str] = None
    telegram_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None

    # Web Dashboard
    web_host: str = "0.0.0.0"
    web_port: int = 8080

    def ensure_directories(self):
        """Create necessary directories if they do not exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
