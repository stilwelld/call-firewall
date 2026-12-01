"""
Firewall Decision Engine for PiCallFirewall.
Evaluates incoming caller ID against Whitelist, Blacklist, Contacts, and Heuristics.
"""

import re
from dataclasses import dataclass
from typing import Optional, Dict, Any
from call_firewall.database import Database
from call_firewall.config import AppConfig


@dataclass
class FirewallDecision:
    disposition: str  # 'BLOCKED', 'ALLOWED', 'WHITELISTED'
    reason: str
    matched_rule_id: Optional[int] = None
    should_hangup: bool = False
    caller_number: str = "UNKNOWN"
    caller_name: str = "UNKNOWN"
    spam_score: Optional[int] = None
    spam_risk: Optional[str] = None


class CallFirewall:
    def __init__(self, db: Database, config: AppConfig, reputation_service: Optional[Any] = None):
        self.db = db
        self.config = config
        self.reputation_service = reputation_service

    def normalize_number(self, number: Optional[str]) -> str:
        """Strip formatting, keeping only digits or standard tokens like 'P'."""
        if not number:
            return ""
        trimmed = number.strip().upper()
        if trimmed in ("P", "PRIVATE", "RESTRICTED", "WITHHELD", "O", "OUT OF AREA", "UNAVAILABLE"):
            return trimmed
        # Remove non-digits
        digits = re.sub(r'\D', '', trimmed)
        # In North America, remove leading 1 if 11 digits
        if len(digits) == 11 and digits.startswith('1'):
            digits = digits[1:]
        return digits if digits else trimmed

    def evaluate(self, caller_number: Optional[str], caller_name: Optional[str]) -> FirewallDecision:
        """
        Evaluate an incoming call against security rules and heuristics.
        Returns a FirewallDecision indicating whether to block or allow.
        """
        raw_num = (caller_number or "").strip()
        raw_name = (caller_name or "").strip()
        clean_num = self.normalize_number(raw_num)
        upper_name = raw_name.upper()

        # Fetch active configuration (from DB or config fallback)
        strict_mode = self.db.get_setting("strict_whitelist_only", str(self.config.strict_whitelist_only)).lower() == 'true'
        block_anon = self.db.get_setting("block_anonymous", str(self.config.block_anonymous)).lower() == 'true'
        block_spoof = self.db.get_setting("block_spoofed_nanp", str(self.config.block_spoofed_nanp)).lower() == 'true'
        block_short = self.db.get_setting("block_short_numbers", str(self.config.block_short_numbers)).lower() == 'true'
        block_neighbor = self.db.get_setting("block_neighbor_spoof", str(self.config.block_neighbor_spoof)).lower() == 'true'
        neighbor_prefix = self.db.get_setting("home_exchange_prefix", self.config.home_exchange_prefix or "")

        # 1. Check Contacts (VIP Phonebook)
        contact = self.db.find_contact_by_number(raw_num)
        if contact:
            return FirewallDecision(
                disposition="WHITELISTED",
                reason=f"Contact Match: {contact['name']}",
                should_hangup=False,
                caller_number=raw_num or "UNKNOWN",
                caller_name=raw_name or contact['name']
            )

        # 2. Check Explicit Whitelist Rules
        whitelist_rules = self.db.get_rules(rule_type="WHITELIST", enabled_only=True)
        for rule in whitelist_rules:
            if self._matches_rule(rule, clean_num, raw_num, upper_name, raw_name):
                self.db.increment_rule_hit(rule['id'])
                return FirewallDecision(
                    disposition="WHITELISTED",
                    reason=f"Whitelist Rule #{rule['id']} ({rule['pattern_type']}: {rule['pattern']})",
                    matched_rule_id=rule['id'],
                    should_hangup=False,
                    caller_number=raw_num or "UNKNOWN",
                    caller_name=raw_name or "UNKNOWN"
                )

        # 3. Strict Mode Check: If strict mode is active and number is not whitelisted, block immediately!
        if strict_mode:
            return FirewallDecision(
                disposition="BLOCKED",
                reason="Strict Mode: Caller not in Whitelist or Contacts",
                should_hangup=True,
                caller_number=raw_num or "UNKNOWN",
                caller_name=raw_name or "UNKNOWN"
            )

        # 4. Check Explicit Blacklist Rules
        blacklist_rules = self.db.get_rules(rule_type="BLACKLIST", enabled_only=True)
        for rule in blacklist_rules:
            if self._matches_rule(rule, clean_num, raw_num, upper_name, raw_name):
                self.db.increment_rule_hit(rule['id'])
                return FirewallDecision(
                    disposition="BLOCKED",
                    reason=f"Blacklist Rule #{rule['id']} ({rule['pattern_type']}: {rule['pattern']})",
                    matched_rule_id=rule['id'],
                    should_hangup=True,
                    caller_number=raw_num or "UNKNOWN",
                    caller_name=raw_name or "UNKNOWN"
                )

        # 5. Heuristic: Anonymous / Private / Restricted Numbers
        is_anonymous = (
            not raw_num or
            clean_num in ("P", "PRIVATE", "RESTRICTED", "WITHHELD", "O", "OUT OF AREA", "UNAVAILABLE", "UNKNOWN") or
            upper_name in ("PRIVATE", "RESTRICTED", "ANONYMOUS", "UNAVAILABLE", "WITHHELD", "PRIVATE CALLER")
        )
        if block_anon and is_anonymous:
            return FirewallDecision(
                disposition="BLOCKED",
                reason="Heuristic: Private / Anonymous / Withheld Caller ID",
                should_hangup=True,
                caller_number=raw_num or "PRIVATE",
                caller_name=raw_name or "ANONYMOUS"
            )

        # 6. Heuristic: Spoofed NANP Numbers
        # In North American 10-digit format (NPA-NXX-XXXX):
        # - NPA (Area code): First digit cannot be 0 or 1
        # - NXX (Central office exchange): First digit cannot be 0 or 1
        # - Obvious spoof patterns: '0000000000', '1111111111', etc.
        if block_spoof and clean_num.isdigit():
            if len(clean_num) == 10:
                area_code_first = clean_num[0]
                exchange_first = clean_num[3]
                if area_code_first in ('0', '1') or exchange_first in ('0', '1'):
                    return FirewallDecision(
                        disposition="BLOCKED",
                        reason=f"Heuristic: Invalid/Spoofed NANP Number format ({clean_num})",
                        should_hangup=True,
                        caller_number=raw_num,
                        caller_name=raw_name or "UNKNOWN"
                    )
                if len(set(clean_num)) == 1:  # All same digit (0000000000, 9999999999)
                    return FirewallDecision(
                        disposition="BLOCKED",
                        reason="Heuristic: Repetitive spoofed number",
                        should_hangup=True,
                        caller_number=raw_num,
                        caller_name=raw_name or "UNKNOWN"
                    )

        # 7. Heuristic: Short Numbers (< 7 digits)
        if block_short and clean_num.isdigit() and 0 < len(clean_num) < 7:
            return FirewallDecision(
                disposition="BLOCKED",
                reason=f"Heuristic: Short/Truncated number ({clean_num})",
                should_hangup=True,
                caller_number=raw_num,
                caller_name=raw_name or "UNKNOWN"
            )

        # 8. Heuristic: Neighbor Spoofing
        # Scammers spoof the victim's own area code + exchange to increase pickup rate
        if block_neighbor and neighbor_prefix and clean_num.isdigit() and len(clean_num) == 10:
            clean_prefix = re.sub(r'\D', '', neighbor_prefix)
            if clean_prefix and clean_num.startswith(clean_prefix):
                return FirewallDecision(
                    disposition="BLOCKED",
                    reason=f"Heuristic: Neighbor Spoofing match ({clean_prefix}xxxx)",
                    should_hangup=True,
                    caller_number=raw_num,
                    caller_name=raw_name or "UNKNOWN"
                )

        # 9. Online Spam Verification & Reputation Lookup
        online_enabled = self.db.get_setting("enable_online_spam_lookup", str(self.config.enable_online_spam_lookup)).lower() == 'true'
        threshold = int(self.db.get_setting("spam_score_threshold", str(self.config.spam_score_threshold)))

        spam_score = None
        spam_risk = None

        if online_enabled and self.reputation_service and clean_num and len(clean_num) >= 7 and clean_num.isdigit():
            try:
                rep = self.reputation_service.lookup(clean_num, timeout=2.0)
                spam_risk = rep.risk_level
                if rep.risk_level != "UNKNOWN":
                    spam_score = rep.score

                if rep.risk_level != "UNKNOWN" and (rep.score >= threshold or rep.risk_level == "HIGH_RISK"):
                    return FirewallDecision(
                        disposition="BLOCKED",
                        reason=f"Online Spam Verification: {rep.risk_level} ({rep.score}/10) - {rep.caller_type}",
                        should_hangup=True,
                        caller_number=raw_num,
                        caller_name=raw_name or "UNKNOWN",
                        spam_score=spam_score,
                        spam_risk=spam_risk
                    )
            except Exception as e:
                # Do not block call if online lookup fails
                pass

        # 10. Default: Allow call
        return FirewallDecision(
            disposition="ALLOWED",
            reason="No spam rules matched (Default Allowed)",
            should_hangup=False,
            caller_number=raw_num or "UNKNOWN",
            caller_name=raw_name or "UNKNOWN",
            spam_score=spam_score,
            spam_risk=spam_risk
        )

    def _matches_rule(self, rule: Dict[str, Any], clean_num: str, raw_num: str, upper_name: str, raw_name: str = "") -> bool:
        """Evaluate if a single rule matches the caller."""
        ptype = rule['pattern_type'].upper()
        pattern = rule['pattern'].strip()

        if ptype == "EXACT":
            rule_clean = self.normalize_number(pattern)
            return bool(rule_clean and (rule_clean == clean_num or rule_clean == raw_num))

        elif ptype == "PREFIX":
            clean_pat = re.sub(r'\D', '', pattern)
            return bool(clean_pat and clean_num.startswith(clean_pat))

        elif ptype == "NAME_CONTAINS":
            if not pattern or not upper_name:
                return False
            collapsed_name = re.sub(r'\s+', ' ', upper_name)
            collapsed_pattern = re.sub(r'\s+', ' ', pattern.upper())
            return bool(pattern.upper() in upper_name or collapsed_pattern in collapsed_name)

        elif ptype == "REGEX":
            if not pattern:
                return False
            try:
                name_target = raw_name or upper_name
                return bool(
                    re.search(pattern, raw_num, re.IGNORECASE)
                    or re.search(pattern, clean_num)
                    or (name_target and re.search(pattern, name_target, re.IGNORECASE))
                )
            except re.error:
                return False

        return False
