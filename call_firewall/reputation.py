"""
Spam verification and reputation lookup service for PiCallFirewall.
Supports online reputation querying, local SQLite caching, and direct links
to popular spam reporting portals (800notes, ShouldIAnswer, WhoCallsMe, Tellows, PhoneBlock).
"""

import re
import json
import logging
import urllib.error
import urllib.request
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional, Dict, Any

from call_firewall.database import Database

logger = logging.getLogger("call_firewall.reputation")


@dataclass
class SpamLookupResult:
    number: str
    clean_number: str
    score: int                  # 0 to 10 scale (0=Clean/Safe, 10=Dangerous Robocall/Fraud)
    risk_level: str             # 'CLEAN', 'NEUTRAL', 'SUSPICIOUS', 'HIGH_RISK', 'UNKNOWN'
    caller_type: str            # 'Robocall', 'Telemarketer', 'Debt Collector', 'Survey', 'Clean', 'Unknown'
    details: str
    provider: str
    cached: bool = False
    web_links: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "number": self.number,
            "clean_number": self.clean_number,
            "score": self.score,
            "risk_level": self.risk_level,
            "caller_type": self.caller_type,
            "details": self.details,
            "provider": self.provider,
            "cached": self.cached,
            "web_links": self.web_links
        }


class SpamReputationService:
    def __init__(self, db: Database, enabled: bool = True, threshold: int = 7,
                 provider: str = "default", api_key: Optional[str] = None,
                 custom_url: Optional[str] = None):
        self.db = db
        self.enabled = enabled
        self.threshold = threshold
        self.provider = provider
        self.api_key = api_key
        self.custom_url = custom_url

    def update_config(self, enabled: Optional[bool] = None,
                      threshold: Optional[int] = None,
                      provider: Optional[str] = None,
                      api_key: Optional[str] = None,
                      custom_url: Optional[str] = None):
        if enabled is not None:
            self.enabled = enabled
        if threshold is not None:
            self.threshold = threshold
        if provider is not None:
            self.provider = provider
        if api_key is not None:
            self.api_key = api_key
        if custom_url is not None:
            self.custom_url = custom_url

    def normalize_digits(self, number: str) -> str:
        """Strip non-digits, keeping clean 10 or 11 digit telephone string."""
        digits = re.sub(r'\D', '', str(number or ''))
        if len(digits) == 11 and digits.startswith('1'):
            digits = digits[1:]
        return digits

    def generate_web_links(self, clean_number: str) -> Dict[str, str]:
        """Generate direct links to premier spam reporting portals for manual review."""
        if not clean_number or len(clean_number) < 7:
            return {}

        formatted_dash = clean_number
        if len(clean_number) == 10:
            formatted_dash = f"{clean_number[:3]}-{clean_number[3:6]}-{clean_number[6:]}"

        return {
            "800notes": f"https://800notes.com/Phone.aspx/{clean_number}",
            "ShouldIAnswer": f"https://www.shouldianswer.com/phone-number/{clean_number}",
            "WhoCallsMe": f"https://whocallsme.com/Phone/{clean_number}",
            "Tellows": f"https://www.tellows.com/num/{clean_number}",
            "PhoneBlock": f"https://phoneblock.net/phoneblock/lookup/{clean_number}",
            "Truecaller": f"https://www.truecaller.com/search/us/{clean_number}"
        }

    def lookup(self, number: str, timeout: float = 2.0, force_refresh: bool = False) -> SpamLookupResult:
        """
        Check spam score for a phone number.
        First checks persistent SQLite cache, then queries online reputation provider.
        """
        clean_num = self.normalize_digits(number)
        links = self.generate_web_links(clean_num)

        if not clean_num or len(clean_num) < 7:
            return SpamLookupResult(
                number=number,
                clean_number=clean_num,
                score=0,
                risk_level="UNKNOWN",
                caller_type="Invalid Number",
                details="Phone number too short or invalid for online lookup",
                provider="local",
                cached=False,
                web_links=links
            )

        # 1. Check SQLite Cache (if not force refresh)
        if not force_refresh:
            cached = self.db.get_cached_reputation(clean_num, max_age_days=7)
            if cached:
                logger.debug(f"Reputation cache hit for {clean_num}: Score {cached['score']}/10 ({cached['risk_level']})")
                return SpamLookupResult(
                    number=number,
                    clean_number=clean_num,
                    score=cached['score'],
                    risk_level=cached['risk_level'],
                    caller_type=cached['caller_type'] or "Unknown",
                    details=cached['details'] or "",
                    provider=cached['provider'] or "cache",
                    cached=True,
                    web_links=links
                )

        # 2. Query Online Provider
        result = self._query_online_provider(clean_num, timeout=timeout)
        result.number = number
        result.web_links = links

        # 3. Store in SQLite Cache if valid response
        if result.risk_level != "UNKNOWN":
            try:
                self.db.save_cached_reputation(
                    number=clean_num,
                    score=result.score,
                    risk_level=result.risk_level,
                    caller_type=result.caller_type,
                    details=result.details,
                    provider=result.provider
                )
            except Exception as e:
                logger.warning(f"Could not cache reputation result: {e}")

        return result

    def _query_online_provider(self, clean_number: str, timeout: float = 2.0) -> SpamLookupResult:
        """Queries the configured online spam verification API."""
        # A. Custom Webhook / API
        if self.provider == "custom" and self.custom_url:
            return self._query_custom_api(clean_number, timeout)

        # B. Tellows Partner API (if API key provided)
        if self.provider == "tellows" and self.api_key:
            return self._query_tellows_api(clean_number, timeout)

        # C. Default Open Provider (Tellows / PhoneBlock public lookup)
        return self._query_open_reputation(clean_number, timeout)

    def _query_open_reputation(self, clean_number: str, timeout: float = 2.0) -> SpamLookupResult:
        """
        Queries community spam verification database (ShouldIAnswer public lookup,
        with Tellows open HTML fallback).
        """
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5"
        }

        # 1. Primary open provider: ShouldIAnswer
        shouldianswer_url = f"https://www.shouldianswer.com/phone-number/{clean_number}"
        last_error = "Online spam verification service did not respond in time"
        try:
            req = urllib.request.Request(shouldianswer_url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    html_content = resp.read().decode("utf-8", errors="ignore")
                    parsed = self._parse_shouldianswer_html(clean_number, html_content)
                    if parsed.risk_level != "UNKNOWN":
                        return parsed
                    last_error = parsed.details
        except urllib.error.HTTPError as he:
            last_error = f"ShouldIAnswer HTTP {he.code}"
            logger.debug(f"HTTP error querying ShouldIAnswer for {clean_number}: {he}")
        except Exception as e:
            last_error = f"ShouldIAnswer lookup failed: {e}"
            logger.debug(f"ShouldIAnswer lookup request timed out or failed: {e}")

        # 2. Secondary open provider fallback: Tellows
        tellows_url = f"https://www.tellows.com/num/{clean_number}"
        try:
            req = urllib.request.Request(tellows_url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    html_content = resp.read().decode("utf-8", errors="ignore")
                    parsed = self._parse_tellows_html(clean_number, html_content)
                    if parsed.risk_level != "UNKNOWN":
                        return parsed
        except urllib.error.HTTPError as he:
            if he.code == 404:
                # 404 on Tellows means number has no negative reports (clean / unrated)
                return SpamLookupResult(
                    number=clean_number,
                    clean_number=clean_number,
                    score=1,
                    risk_level="CLEAN",
                    caller_type="Unreported",
                    details="No spam complaints found on spam verification websites",
                    provider="tellows_open"
                )
            logger.debug(f"HTTP error querying Tellows for {clean_number}: {he}")
        except Exception as e:
            logger.debug(f"Tellows lookup request timed out or failed: {e}")

        # Fallback if all open providers unavailable or rate limited: return UNKNOWN
        return SpamLookupResult(
            number=clean_number,
            clean_number=clean_number,
            score=0,
            risk_level="UNKNOWN",
            caller_type="Unknown",
            details=last_error,
            provider="open_fallback"
        )

    def _parse_shouldianswer_html(self, clean_number: str, html: str) -> SpamLookupResult:
        """Extracts community rating (positive/neutral/negative/unknown), counts, and category from ShouldIAnswer HTML."""
        m_score = re.search(
            r'<div[^>]*class=["\'][^"\']*scoreContainer[^"\']*["\'][^>]*>\s*<div[^>]*class=["\'][^"\']*\bscore\s+(negative|neutral|positive|unknown)\b',
            html,
            re.IGNORECASE | re.DOTALL,
        )
        if not m_score:
            return SpamLookupResult(
                number=clean_number,
                clean_number=clean_number,
                score=0,
                risk_level="UNKNOWN",
                caller_type="Unknown",
                details="Could not parse ShouldIAnswer rating page",
                provider="shouldianswer_open",
            )

        rating_class = m_score.group(1).lower()

        # Extract plain text from infox summary block
        info_text = ""
        m_info = re.search(r'<div[^>]*class=["\'][^"\']*infox[^"\']*["\'][^>]*>(.*?)</div>', html, re.IGNORECASE | re.DOTALL)
        if m_info:
            info_text = re.sub(r'<[^>]+>', ' ', m_info.group(1))
            info_text = re.sub(r'\s+', ' ', info_text).strip()

        # Extract rating counts (e.g. "39 users rated it as negative", "single user as neutral")
        counts = {"negative": 0, "neutral": 0, "positive": 0}
        for count_str, kind in re.findall(
            r'(\d+|single)\s+users?\s+(?:rated\s+it\s+)?as\s+(negative|neutral|positive)',
            info_text,
            re.IGNORECASE,
        ):
            counts[kind.lower()] += 1 if count_str.lower() == "single" else int(count_str)

        neg_count = counts["negative"]
        neu_count = counts["neutral"]
        pos_count = counts["positive"]

        # Extract primary caller category
        caller_type = "Unknown"
        m_cat = re.search(
            r'mostly categorized as\s+([A-Za-z0-9 /&_-]+?)(?:\s*\(\d+\s*times?\)|\.|,|$)',
            info_text,
            re.IGNORECASE,
        )
        if m_cat:
            caller_type = m_cat.group(1).strip()
        else:
            m_label = re.search(r'<div[^>]*class=["\']number["\'][^>]*>.*?<span[^>]*>\s*([^<]+?)\s*</span>', html, re.IGNORECASE | re.DOTALL)
            if m_label:
                label_txt = re.sub(r'^(NEGATIVE|NEUTRAL|POSITIVE)\s+', '', m_label.group(1).strip(), flags=re.IGNORECASE).strip()
                if label_txt and label_txt.lower() not in ("toll free", "landline", "mobile"):
                    caller_type = label_txt.title()

        # Map rating + report volume to 0-10 score & risk level
        if rating_class == "negative":
            if neg_count >= 10:
                score = 10
                risk = "HIGH_RISK"
            elif neg_count >= 3:
                score = 8
                risk = "HIGH_RISK"
            else:
                score = 7
                risk = "SUSPICIOUS"
            if caller_type == "Unknown":
                caller_type = "Spam / Robocall"
            details = f"ShouldIAnswer: Negative rating ({neg_count} negative, {neu_count} neutral, {pos_count} positive reports)"
        elif rating_class == "neutral":
            score = 5 if neg_count > pos_count else 4
            risk = "NEUTRAL"
            if caller_type == "Unknown":
                caller_type = "Neutral / Mixed"
            details = f"ShouldIAnswer: Neutral rating ({neg_count} negative, {neu_count} neutral, {pos_count} positive reports)"
        elif rating_class == "positive":
            score = 1
            risk = "CLEAN"
            if caller_type == "Unknown":
                caller_type = "Legitimate"
            details = f"ShouldIAnswer: Positive rating ({pos_count} positive, {neg_count} negative reports)"
        else:  # "unknown" (explicitly no negative reports in database)
            score = 1
            risk = "CLEAN"
            caller_type = "Unreported"
            details = "No spam complaints found on ShouldIAnswer"

        return SpamLookupResult(
            number=clean_number,
            clean_number=clean_number,
            score=score,
            risk_level=risk,
            caller_type=caller_type,
            details=details,
            provider="shouldianswer_open",
        )

    def _parse_tellows_html(self, clean_number: str, html: str) -> SpamLookupResult:
        """Extracts Tellows score (1=Safe to 9=Dangerous) and caller type from HTML."""
        # 1. Look for score image / class: e.g. score7.png or score_7 or title="score 8"
        score = 0
        m_score = re.search(r'score[_\s-]?([1-9])(?:\.png|\.svg|\b)', html, re.IGNORECASE)
        if not m_score:
            m_score = re.search(r'(?:tellows score|score:?)\s*([1-9])', html, re.IGNORECASE)

        if m_score:
            raw_score = int(m_score.group(1))
            # Map Tellows 1-9 to standard 0-10:
            # 1-3 = Safe (score 1-3)
            # 4-6 = Neutral/Suspicious (score 4-6)
            # 7-9 = Dangerous/Spam (score 8-10)
            if raw_score <= 3:
                score = raw_score
                risk = "CLEAN"
            elif raw_score <= 5:
                score = raw_score
                risk = "NEUTRAL"
            elif raw_score <= 7:
                score = raw_score + 1
                risk = "SUSPICIOUS"
            else:
                score = 10
                risk = "HIGH_RISK"
        else:
            score = 0
            risk = "UNKNOWN"

        # 2. Extract Caller Type keyword
        caller_type = "Spam / Robocall" if risk in ("SUSPICIOUS", "HIGH_RISK") else "Unknown"
        for kw in ["Telemarketer", "Robocall", "Debt Collector", "Survey", "Ping Call", "Sweepstakes", "Financial Service", "Scam"]:
            if re.search(rf'\b{kw}\b', html, re.IGNORECASE):
                caller_type = kw
                break

        # 3. Extract search / complaint count if present
        details = f"Community Score: {score}/10"
        m_searches = re.search(r'([0-9,]+)\s*(?:search requests|searches|complaints)', html, re.IGNORECASE)
        if m_searches:
            details += f" ({m_searches.group(1)} complaints recorded)"

        return SpamLookupResult(
            number=clean_number,
            clean_number=clean_number,
            score=score,
            risk_level=risk,
            caller_type=caller_type,
            details=details,
            provider="tellows_open"
        )

    def _query_tellows_api(self, clean_number: str, timeout: float) -> SpamLookupResult:
        """Official Tellows API query with API key."""
        url = f"https://www.tellows.com/basic/num/{clean_number}?json=1&apikey={self.api_key}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PiCallFirewall/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode())
                score = int(data.get("score", 0))
                risk = "HIGH_RISK" if score >= 7 else ("SUSPICIOUS" if score >= 5 else "CLEAN")
                return SpamLookupResult(
                    number=clean_number,
                    clean_number=clean_number,
                    score=score,
                    risk_level=risk,
                    caller_type=data.get("callertype", "Robocall"),
                    details=f"Tellows Score {score}/10: {data.get('comments', 0)} comments",
                    provider="tellows_api"
                )
        except Exception as e:
            logger.warning(f"Tellows API error: {e}")
            return self._query_open_reputation(clean_number, timeout)

    def _query_custom_api(self, clean_number: str, timeout: float) -> SpamLookupResult:
        """Custom user-provided REST API endpoint."""
        url = self.custom_url.replace("{number}", clean_number)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PiCallFirewall/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode())
                score = int(data.get("score", 0))
                risk = data.get("risk_level", "HIGH_RISK" if score >= 7 else "CLEAN")
                return SpamLookupResult(
                    number=clean_number,
                    clean_number=clean_number,
                    score=score,
                    risk_level=risk,
                    caller_type=data.get("caller_type", "Custom"),
                    details=data.get("details", f"Score {score}/10"),
                    provider="custom_api"
                )
        except Exception as e:
            logger.warning(f"Custom spam reputation API error: {e}")
            return self._query_open_reputation(clean_number, timeout)
