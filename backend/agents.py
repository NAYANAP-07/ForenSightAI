import re
from typing import Any

# ── Agent 1: Investigation / Threat Classification ──────────────────────────
THREAT_CATEGORIES = {
    "Authentication Anomalies": {
        "keywords": ["login", "credential", "password", "auth", "failed login", "brute force", "logout", "session"],
        "indicator": "Suspicious authentication activity detected",
        "recommendation": "Review authentication logs for failed attempts and unusual login patterns"
    },
    "Removable Storage": {
        "keywords": ["usb", "external drive", "flash drive", "removable", "portable drive", "thumb drive"],
        "indicator": "Potential data transfer via removable media",
        "recommendation": "Audit USB device connection history and check for data copied to external media"
    },
    "Evidence Destruction": {
        "keywords": ["delete", "wipe", "format", "shred", "erase", "clear logs", "destroy", "overwrite"],
        "indicator": "Possible anti-forensic or evidence destruction activity",
        "recommendation": "Recover deleted artifacts; check recycle bin, shadow copies, and file system metadata"
    },
    "Email Exfiltration": {
        "keywords": ["smtp", "attachment", "forwarded", "email", "outbox", "sent", "cc", "bcc", "mail"],
        "indicator": "Potential data exfiltration via email",
        "recommendation": "Review outbound email logs for large attachments or unusual recipient domains"
    },
    "Privilege Escalation": {
        "keywords": ["admin", "root", "sudo", "privilege", "escalate", "superuser", "elevated", "system account"],
        "indicator": "Possible privilege escalation attempt",
        "recommendation": "Audit account privilege changes and check for unauthorized admin access"
    },
    "Sensitive Documents": {
        "keywords": ["confidential", "classified", "secret", "proprietary", "restricted", "sensitive", "top secret"],
        "indicator": "Access to or handling of sensitive/classified documents",
        "recommendation": "Track access to sensitive documents and review data loss prevention (DLP) logs"
    },
}

def run_investigation_agent(text: str) -> list[dict]:
    text_lower = text.lower()
    findings = []
    for category, cfg in THREAT_CATEGORIES.items():
        matched = [kw for kw in cfg["keywords"] if kw in text_lower]
        if matched:
            findings.append({
                "category": category,
                "finding": f"Detected keywords: {', '.join(matched)}",
                "indicator": cfg["indicator"],
                "recommendation": cfg["recommendation"],
                "matched_keywords": matched
            })
    return findings


# ── Agent 2: Timeline Extraction ─────────────────────────────────────────────
TIME_PATTERNS = [
    r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?',   # ISO 8601
    r'\d{2}/\d{2}/\d{4} \d{2}:\d{2}(:\d{2})?',       # MM/DD/YYYY HH:MM
    r'\d{1,2}:\d{2}(:\d{2})?\s?(AM|PM|am|pm)',         # 12-hr
    r'\d{2}:\d{2}:\d{2}',                              # HH:MM:SS
]
COMBINED_TIME_RE = re.compile('|'.join(TIME_PATTERNS))

def run_timeline_agent(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = COMBINED_TIME_RE.search(line)
        if match:
            timestamp = match.group(0).strip()
            description = line.replace(timestamp, "").strip(" -:[]")
            events.append({"timestamp": timestamp, "description": description or line})
    if not events:
        return [{"timestamp": "N/A", "description": "No timestamped events found in evidence"}]
    return sorted(events, key=lambda e: e["timestamp"])


# ── Agent 3: IOC Extraction ──────────────────────────────────────────────────
IOC_PATTERNS = {
    "ip_addresses": r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
    "email_addresses": r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b',
    "urls": r'https?://[^\s\'"<>]+',
    "domains": r'\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|gov|edu|co|uk|de|ru|cn|info|biz)\b',
    "filenames": r'\b[\w\-]+\.(?:exe|pdf|zip|rar|log|sql|csv|docx?|xlsx?|ps1|bat|sh|py|js|dll|sys)\b',
    "usernames": r'(?:user(?:name)?|login|account)[:\s=]+([A-Za-z0-9_.\-@]+)',
    "usb_events": r'(?:USB|VID_|PID_|drive [A-Z]:)[^\n]*',
    "hashes": r'\b(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{64})\b',
}

def run_ioc_agent(text: str) -> dict[str, list]:
    iocs: dict[str, list] = {}
    emails = set(re.findall(IOC_PATTERNS["email_addresses"], text))
    urls = set(re.findall(IOC_PATTERNS["urls"], text))
    iocs["ip_addresses"] = list(set(re.findall(IOC_PATTERNS["ip_addresses"], text)))
    iocs["email_addresses"] = list(emails)
    iocs["urls"] = list(urls)
    raw_domains = set(re.findall(IOC_PATTERNS["domains"], text))
    iocs["domains"] = [d for d in raw_domains if d not in emails and not any(d in u for u in urls)]
    iocs["filenames"] = list(set(re.findall(IOC_PATTERNS["filenames"], text, re.IGNORECASE)))
    iocs["usernames"] = list(set(re.findall(IOC_PATTERNS["usernames"], text, re.IGNORECASE)))
    iocs["usb_events"] = list(set(re.findall(IOC_PATTERNS["usb_events"], text)))
    iocs["hashes"] = list(set(re.findall(IOC_PATTERNS["hashes"], text)))
    return iocs


# ── Agent 4: Risk Scoring ────────────────────────────────────────────────────
RISK_KEYWORDS = {
    "exfiltration": 20, "unauthorized access": 20, "malware": 20,
    "backdoor": 20, "ransom": 20, "data breach": 15, "credential dump": 15,
    "lateral movement": 15, "keylogger": 12, "phishing": 12, "rootkit": 12,
    "privilege escalation": 10, "suspicious": 8, "anomaly": 8,
    "delete": 5, "wipe": 5, "classified": 5,
}

def run_risk_agent(text: str) -> dict[str, Any]:
    text_lower = text.lower()
    score = 0
    breakdown = {}
    for kw, weight in RISK_KEYWORDS.items():
        if kw in text_lower:
            count = text_lower.count(kw)
            contribution = min(weight, weight * min(count, 3))
            score += contribution
            breakdown[kw] = {"count": count, "contribution": contribution}
    score = min(score, 100)
    if score < 25:
        level = "LOW"
    elif score < 50:
        level = "MEDIUM"
    elif score < 75:
        level = "HIGH"
    else:
        level = "CRITICAL"
    return {"score": score, "level": level, "breakdown": breakdown}


# ── Agent 5: Cross-case Correlation ─────────────────────────────────────────
def run_correlation_agent(current_iocs: dict, all_investigations: list[dict]) -> dict[str, Any]:
    """Compare current IOCs against all prior investigation IOC sets."""
    current_flat = {
        "ip_addresses": set(current_iocs.get("ip_addresses", [])),
        "email_addresses": set(current_iocs.get("email_addresses", [])),
        "filenames": set(current_iocs.get("filenames", [])),
        "usernames": set(current_iocs.get("usernames", [])),
        "usb_events": set(current_iocs.get("usb_events", [])),
    }

    correlated_cases = []
    total_matches = 0

    for inv in all_investigations:
        prior_iocs = inv.get("iocs", {})
        matches = {}
        for field in current_flat:
            prior_set = set(prior_iocs.get(field, []))
            overlap = list(current_flat[field] & prior_set)
            if overlap:
                matches[field] = overlap
        if matches:
            match_count = sum(len(v) for v in matches.values())
            total_matches += match_count
            correlated_cases.append({
                "investigation_id": inv["id"],
                "evidence_id": inv["evidence_id"],
                "matches": matches,
                "match_count": match_count
            })

    if total_matches == 0:
        threat_level = "LOW"
    elif total_matches < 5:
        threat_level = "MEDIUM"
    else:
        threat_level = "HIGH"

    return {
        "correlated_cases": correlated_cases,
        "total_matches": total_matches,
        "threat_level": threat_level
    }
