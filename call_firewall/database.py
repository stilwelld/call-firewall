"""
Database management for PiCallFirewall using SQLite.
Stores call logs, whitelist/blacklist rules, contacts, and settings.
"""

import sqlite3
import threading
from datetime import datetime, date
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple


class Database:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")  # Write-Ahead Logging for high concurrency
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self):
        """Create tables if not already present, and insert seed rules."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                # Call logs table
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS call_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    caller_number TEXT,
                    caller_name TEXT,
                    disposition TEXT NOT NULL,
                    reason TEXT,
                    matched_rule_id INTEGER,
                    ring_count INTEGER DEFAULT 1,
                    spam_score INTEGER,
                    spam_risk TEXT,
                    raw_data TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_call_logs_timestamp ON call_logs(timestamp DESC);")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_call_logs_number ON call_logs(caller_number);")

                # Column migrations for existing tables
                try:
                    cursor.execute("ALTER TABLE call_logs ADD COLUMN spam_score INTEGER;")
                except sqlite3.OperationalError:
                    pass
                try:
                    cursor.execute("ALTER TABLE call_logs ADD COLUMN spam_risk TEXT;")
                except sqlite3.OperationalError:
                    pass

                # Online Spam Verification & Reputation Cache table
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS reputation_cache (
                    phone_number TEXT PRIMARY KEY,
                    score INTEGER,
                    risk_level TEXT,
                    caller_type TEXT,
                    details TEXT,
                    provider TEXT,
                    cached_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_reputation_cached_at ON reputation_cache(cached_at);")

                # Firewall rules table (Blacklist / Whitelist)
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,         -- 'BLACKLIST' or 'WHITELIST'
                    pattern_type TEXT NOT NULL,      -- 'EXACT', 'PREFIX', 'REGEX', 'NAME_CONTAINS'
                    pattern TEXT NOT NULL,           -- e.g. '8005551212', '800*', '^800.*', 'SPAM'
                    notes TEXT,
                    enabled INTEGER DEFAULT 1,
                    hit_count INTEGER DEFAULT 0,
                    last_hit DATETIME,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_rules_type ON rules(rule_type, enabled);")

                # Contacts / VIP Phonebook table
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS contacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    phone_number TEXT NOT NULL UNIQUE,
                    notes TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_contacts_number ON contacts(phone_number);")

                # Key-Value Settings table
                cursor.execute("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                """)

                # Seed default spam keyword rules if rules table is completely empty
                cursor.execute("SELECT COUNT(*) FROM rules;")
                if cursor.fetchone()[0] == 0:
                    seed_rules = [
                        ('BLACKLIST', 'NAME_CONTAINS', 'SPAM', 'Common spam caller ID flag', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'ROBOCALL', 'Robocall caller ID flag', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'TELEMARKET', 'Telemarketer flag', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'POLITICAL', 'Political robo campaign', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'DONATION', 'Fundraising robo call', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'SURVEY', 'Automated survey', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'FRAUD', 'Known fraudulent call', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'SCAM', 'Known scam call', 1),
                        ('BLACKLIST', 'NAME_CONTAINS', 'POTENTIAL SPAM', 'Carrier flagged potential spam', 1),
                        ('BLACKLIST', 'EXACT', '0000000000', 'Spoofed zero number', 1),
                    ]
                    cursor.executemany("""
                    INSERT INTO rules (rule_type, pattern_type, pattern, notes, enabled)
                    VALUES (?, ?, ?, ?, ?);
                    """, seed_rules)

                conn.commit()

    # --- Rules Operations ---

    def get_rules(self, rule_type: Optional[str] = None, enabled_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                query = "SELECT * FROM rules WHERE 1=1"
                params = []
                if rule_type:
                    query += " AND rule_type = ?"
                    params.append(rule_type.upper())
                if enabled_only:
                    query += " AND enabled = 1"
                query += " ORDER BY id DESC"
                rows = conn.execute(query, params).fetchall()
                return [dict(r) for r in rows]

    def add_rule(self, rule_type: str, pattern_type: str, pattern: str, notes: str = "", enabled: bool = True) -> int:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                INSERT INTO rules (rule_type, pattern_type, pattern, notes, enabled)
                VALUES (?, ?, ?, ?, ?);
                """, (rule_type.upper(), pattern_type.upper(), pattern.strip(), notes.strip(), 1 if enabled else 0))
                conn.commit()
                return cursor.lastrowid

    def delete_rule(self, rule_id: int) -> bool:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
                conn.commit()
                return cursor.rowcount > 0

    def toggle_rule(self, rule_id: int, enabled: Optional[bool] = None) -> bool:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if enabled is None:
                    cursor.execute("UPDATE rules SET enabled = 1 - enabled WHERE id = ?", (rule_id,))
                else:
                    cursor.execute("UPDATE rules SET enabled = ? WHERE id = ?", (1 if enabled else 0, rule_id))
                conn.commit()
                return cursor.rowcount > 0

    def increment_rule_hit(self, rule_id: int):
        with self._lock:
            with self._get_connection() as conn:
                now = datetime.now().isoformat()
                conn.execute("""
                UPDATE rules 
                SET hit_count = hit_count + 1, last_hit = ?
                WHERE id = ?;
                """, (now, rule_id))
                conn.commit()

    # --- Call Logs Operations ---

    def log_call(self, caller_number: Optional[str], caller_name: Optional[str],
                 disposition: str, reason: str, matched_rule_id: Optional[int] = None,
                 ring_count: int = 1, spam_score: Optional[int] = None,
                 spam_risk: Optional[str] = None, raw_data: Optional[str] = None) -> int:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("""
                INSERT INTO call_logs (caller_number, caller_name, disposition, reason, matched_rule_id, ring_count, spam_score, spam_risk, raw_data, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    caller_number or "UNKNOWN",
                    caller_name or "UNKNOWN",
                    disposition.upper(),
                    reason,
                    matched_rule_id,
                    ring_count,
                    spam_score,
                    spam_risk,
                    raw_data,
                    now
                ))
                conn.commit()
                return cursor.lastrowid

    # --- Reputation Cache Operations ---

    def get_cached_reputation(self, number: str, max_age_days: int = 7) -> Optional[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute("""
                SELECT * FROM reputation_cache
                WHERE phone_number = ? AND cached_at >= datetime('now', ?);
                """, (number, f"-{max_age_days} days")).fetchone()
                return dict(row) if row else None

    def save_cached_reputation(self, number: str, score: int, risk_level: str,
                               caller_type: str, details: str, provider: str):
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("""
                INSERT INTO reputation_cache (phone_number, score, risk_level, caller_type, details, provider, cached_at)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(phone_number) DO UPDATE SET
                    score = excluded.score,
                    risk_level = excluded.risk_level,
                    caller_type = excluded.caller_type,
                    details = excluded.details,
                    provider = excluded.provider,
                    cached_at = CURRENT_TIMESTAMP;
                """, (number, score, risk_level, caller_type, details, provider))
                conn.commit()

    def get_call_logs(self, limit: int = 100, offset: int = 0, disposition: Optional[str] = None, search: Optional[str] = None) -> Tuple[List[Dict[str, Any]], int]:
        with self._lock:
            with self._get_connection() as conn:
                query = "SELECT * FROM call_logs WHERE 1=1"
                count_query = "SELECT COUNT(*) FROM call_logs WHERE 1=1"
                params = []

                if disposition and disposition != "ALL":
                    query += " AND disposition = ?"
                    count_query += " AND disposition = ?"
                    params.append(disposition.upper())

                if search:
                    term = f"%{search.strip()}%"
                    query += " AND (caller_number LIKE ? OR caller_name LIKE ? OR reason LIKE ?)"
                    count_query += " AND (caller_number LIKE ? OR caller_name LIKE ? OR reason LIKE ?)"
                    params.extend([term, term, term])

                total = conn.execute(count_query, params).fetchone()[0]

                query += " ORDER BY id DESC LIMIT ? OFFSET ?"
                rows = conn.execute(query, params + [limit, offset]).fetchall()
                return [dict(r) for r in rows], total

    def clear_call_logs(self):
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM call_logs;")
                conn.commit()

    # --- Contacts Operations ---

    def get_contacts(self) -> List[Dict[str, Any]]:
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute("SELECT * FROM contacts ORDER BY name ASC").fetchall()
                return [dict(r) for r in rows]

    def add_contact(self, name: str, phone_number: str, notes: str = "") -> int:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                INSERT OR REPLACE INTO contacts (name, phone_number, notes)
                VALUES (?, ?, ?);
                """, (name.strip(), phone_number.strip(), notes.strip()))
                conn.commit()
                return cursor.lastrowid

    def delete_contact(self, contact_id: int) -> bool:
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM contacts WHERE id = ?", (contact_id,))
                conn.commit()
                return cursor.rowcount > 0

    def find_contact_by_number(self, number: str) -> Optional[Dict[str, Any]]:
        """Look up contact by normalized phone number (last 10 digits match)."""
        clean_num = ''.join(c for c in number if c.isdigit())
        if not clean_num:
            return None
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute("SELECT * FROM contacts").fetchall()
                for r in rows:
                    contact_clean = ''.join(c for c in r['phone_number'] if c.isdigit())
                    if contact_clean and (contact_clean == clean_num or clean_num.endswith(contact_clean) or contact_clean.endswith(clean_num)):
                        return dict(r)
        return None

    # --- Statistics Operations ---

    def get_statistics(self) -> Dict[str, Any]:
        with self._lock:
            with self._get_connection() as conn:
                today_str = date.today().strftime("%Y-%m-%d")

                total_calls = conn.execute("SELECT COUNT(*) FROM call_logs").fetchone()[0]
                blocked_calls = conn.execute("SELECT COUNT(*) FROM call_logs WHERE disposition = 'BLOCKED'").fetchone()[0]
                allowed_calls = conn.execute("SELECT COUNT(*) FROM call_logs WHERE disposition IN ('ALLOWED', 'WHITELISTED')").fetchone()[0]
                
                today_calls = conn.execute("SELECT COUNT(*) FROM call_logs WHERE timestamp >= date('now', 'start of day')").fetchone()[0]
                today_blocked = conn.execute("SELECT COUNT(*) FROM call_logs WHERE disposition = 'BLOCKED' AND timestamp >= date('now', 'start of day')").fetchone()[0]

                block_rate = round((blocked_calls / total_calls * 100), 1) if total_calls > 0 else 0.0

                return {
                    "total_calls": total_calls,
                    "blocked_calls": blocked_calls,
                    "allowed_calls": allowed_calls,
                    "block_rate": block_rate,
                    "today_calls": today_calls,
                    "today_blocked": today_blocked
                }

    # --- Settings Operations ---

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
                return row[0] if row else default

    def set_setting(self, key: str, value: str):
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("""
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, (key, str(value)))
                conn.commit()

    def get_all_settings(self) -> Dict[str, str]:
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute("SELECT key, value FROM settings").fetchall()
                return {r[0]: r[1] for r in rows}
