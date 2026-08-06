import socket
import ssl
import re
from datetime import datetime, timezone

import whois

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "gq", "tk", "ml", "cf", "work", "support", "buzz"
}


def add_feature(features, label, score, detail):
    features.append({
        "label": label,
        "score": round(min(max(score, 0.0), 1.0), 4),
        "detail": detail
    })


def is_ip_address(domain):
    return bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", domain))


def get_domain_parts(domain):
    parts = domain.lower().split(".")
    return [p for p in parts if p]


def get_domain_age_days(domain):
    try:
        info = whois.whois(domain)
        creation_date = info.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if not creation_date:
            return None

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        age_days = (now - creation_date).days

        if age_days < 0:
            return None

        return age_days
    except Exception:
        return None


def get_infra_result(domain):
    domain = (domain or "").strip().lower()
    risk = 0.0
    signals = []
    features = []

    dns_ok = False
    ssl_ok = False

    try:
        socket.gethostbyname(domain)
        dns_ok = True
    except Exception:
        risk += 0.25
        signals.append("DNS resolution failed")
        add_feature(features, "DNS resolution failed", 0.82, f"The domain {domain} did not resolve during DNS lookup.")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure_sock:
                cert = secure_sock.getpeercert()
                ssl_ok = True
                if not cert:
                    risk += 0.15
                    signals.append("empty SSL certificate")
                    add_feature(features, "Empty SSL certificate", 0.7, "A TLS connection succeeded but no certificate details were returned.")
    except Exception:
        risk += 0.25
        signals.append("SSL handshake failed")
        add_feature(features, "SSL handshake failed", 0.8, f"The validator could not complete a TLS handshake with {domain} on port 443.")

    if is_ip_address(domain):
        risk += 0.25
        signals.append("raw IP used as domain")
        add_feature(features, "Raw IP used instead of domain", 0.92, f"The URL host '{domain}' is an IP address rather than a normal domain name.")

    parts = get_domain_parts(domain)

    if len(parts) > 3:
        risk += 0.10
        signals.append("many subdomains")
        add_feature(features, "Many subdomains", min(0.55 + len(parts) * 0.05, 0.82), f"The domain has {len(parts)} labels, which can be used to mimic trusted hosts.")

    hyphen_count = domain.count("-")
    if hyphen_count >= 2:
        risk += 0.10
        signals.append("multiple hyphens in domain")
        add_feature(features, "Hyphen-heavy domain", min(0.5 + hyphen_count * 0.06, 0.8), f"The domain contains {hyphen_count} hyphen(s), a common phishing naming pattern.")

    digit_count = sum(ch.isdigit() for ch in domain)
    if digit_count >= 4:
        risk += 0.10
        signals.append("many digits in domain")
        add_feature(features, "Digit-heavy domain", min(0.5 + digit_count * 0.03, 0.8), f"The domain contains {digit_count} numeric character(s).")

    if "xn--" in domain:
        risk += 0.20
        signals.append("punycode domain detected")
        add_feature(features, "Punycode host detected", 0.88, "The domain contains 'xn--', which can indicate an internationalized lookalike domain.")

    if parts:
        tld = parts[-1]
        if tld in SUSPICIOUS_TLDS:
            risk += 0.10
            signals.append(f"suspicious TLD: .{tld}")
            add_feature(features, "Suspicious top-level domain", 0.72, f"The domain uses .{tld}, which appears frequently in suspicious URL datasets.")

    age_days = get_domain_age_days(domain)
    if age_days is None:
        signals.append("domain age unavailable")
        add_feature(features, "Domain age unavailable", 0.42, "WHOIS registration age could not be determined for this domain.")
    else:
        signals.append(f"domain age: {age_days} days")

        if age_days <= 7:
            risk += 0.35
            signals.append("very newly registered domain")
            add_feature(features, "Very new domain", 0.96, f"The domain appears to be only {age_days} day(s) old.")
        elif age_days <= 30:
            risk += 0.25
            signals.append("newly registered domain")
            add_feature(features, "Newly registered domain", 0.86, f"The domain appears to be {age_days} day(s) old.")
        elif age_days <= 90:
            risk += 0.12
            signals.append("recent domain")
            add_feature(features, "Recently registered domain", 0.68, f"The domain appears to be {age_days} day(s) old.")
        else:
            add_feature(features, "Older established domain", min(0.55 + min(age_days, 3650) / 8000, 0.9), f"The domain appears to be {age_days} day(s) old, which reduces infrastructure suspicion.")

    if dns_ok:
        signals.append("DNS resolved")
    if ssl_ok:
        signals.append("SSL certificate reachable")

    risk = max(0.0, min(risk, 1.0))
    decision = risk >= 0.45
    confidence = risk if decision else (1 - risk)
    confidence = round(max(0.5, min(confidence, 1.0)), 4)

    if not features:
        add_feature(features, "No strong infrastructure red flags", max(0.55, 1 - risk), "DNS, SSL, and domain-structure checks did not expose major risk.")

    if decision:
        reason = "Infrastructure signals show suspicious hosting, domain, certificate, or registration characteristics."
    else:
        reason = "Infrastructure checks do not strongly indicate suspicious hosting or domain traits."

    return {
        "decision": decision,
        "confidence": confidence,
        "stake": round(confidence * 0.001, 6),
        "risk_score": round(risk, 4),
        "reason": reason,
        "signals": signals[:10],
        "top_features": sorted(features, key=lambda x: x.get("score", 0), reverse=True)[:5]
    }
