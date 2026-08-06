import requests
import re
from bs4 import BeautifulSoup

SUSPICIOUS_PATTERNS = [
    (r"eval\s*\(", "eval() usage", 0.78),
    (r"document\.write\s*\(", "document.write usage", 0.55),
    (r"window\.location", "window.location redirect", 0.65),
    (r"location\.href", "location.href redirect", 0.65),
    (r"top\.location", "top.location redirect", 0.65),
    (r"atob\s*\(", "base64 decode via atob", 0.72),
    (r"unescape\s*\(", "unescape usage", 0.62),
    (r"fromCharCode\s*\(", "fromCharCode obfuscation", 0.72),
    (r"XMLHttpRequest", "XMLHttpRequest present", 0.52),
    (r"fetch\s*\(", "fetch() requests present", 0.52),
    (r"addEventListener\s*\(\s*['\"](keydown|keypress|input|submit)['\"]", "credential/event interception", 0.82),
    (r"localStorage", "localStorage access", 0.45),
    (r"sessionStorage", "sessionStorage access", 0.45),
    (r"\\x[0-9a-fA-F]{2}", "hex obfuscation pattern", 0.75),
]

EXFIL_PATTERNS = [
    r"fetch\s*\([^)]*(login|verify|submit|credential|password|otp|token)",
    r"XMLHttpRequest[^\n]{0,120}(send|open)",
    r"navigator\.sendBeacon",
]

REDIRECT_AFTER_SUBMIT_PATTERNS = [
    r"addEventListener\s*\(\s*['\"]submit['\"]",
    r"onsubmit\s*=",
]


def add_feature(features, label, score, detail):
    features.append({
        "label": label,
        "score": round(min(max(score, 0.0), 1.0), 4),
        "detail": detail
    })


def extract_js_features(html):
    soup = BeautifulSoup(html, "html.parser")
    inline_scripts = []
    external_scripts = []

    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            external_scripts.append(src)
        else:
            content = script.get_text(strip=False)
            if content:
                inline_scripts.append(content)

    inline_code = "\n".join(inline_scripts)
    return inline_code, external_scripts, len(soup.find_all("script"))


def analyze_js(js_code, external_scripts, total_script_tags):
    if not js_code and not external_scripts:
        return {
            "decision": False,
            "confidence": 0.7,
            "stake": 0.0004,
            "risk_score": 0.2,
            "reason": "No significant JavaScript behavior detected.",
            "signals": ["no significant javascript found"],
            "top_features": [{
                "label": "Low JavaScript activity",
                "score": 0.8,
                "detail": "The page did not expose meaningful inline or external JavaScript patterns during analysis."
            }]
        }

    risk = 0.0
    signals = []
    features = []

    for pattern, label, score in SUSPICIOUS_PATTERNS:
        if re.search(pattern, js_code, re.IGNORECASE):
            risk += 0.08
            signals.append(label)
            add_feature(features, label, score, f"Pattern '{label}' was found in the page JavaScript.")

    if len(js_code) > 8000:
        risk += 0.08
        signals.append("large inline script body")
        add_feature(features, "Large inline script body", 0.55, f"Inline JavaScript length is {len(js_code)} characters, which is unusually large for a simple page.")

    if re.search(r"[A-Za-z0-9+/]{200,}={0,2}", js_code):
        risk += 0.10
        signals.append("long base64-like blob present")
        add_feature(features, "Long encoded blob detected", 0.8, "A long base64-like string was found, which can indicate encoded payloads or script packing.")

    if total_script_tags >= 10:
        risk += 0.08
        signals.append(f"{total_script_tags} script tags found")
        add_feature(features, "Many script tags loaded", min(0.45 + total_script_tags * 0.02, 0.78), f"The page contains {total_script_tags} script tags.")

    suspicious_external = []
    for src in external_scripts:
        src_lower = src.lower()
        if any(x in src_lower for x in ["track", "redirect", "captcha", "verify", "login"]):
            suspicious_external.append(src)

    if suspicious_external:
        risk += min(0.15, len(suspicious_external) * 0.05)
        signals.append("suspicious external script names")
        add_feature(features, "Suspicious external script paths", min(0.55 + len(suspicious_external) * 0.05, 0.82), f"External script names include patterns like {suspicious_external[0][:80]}.")

    if any(re.search(p, js_code, re.IGNORECASE) for p in EXFIL_PATTERNS):
        risk += 0.12
        signals.append("possible credential exfiltration flow")
        add_feature(features, "Possible data exfiltration call", 0.9, "JavaScript shows network-send patterns that could transmit credentials or captured input.")

    if any(re.search(p, js_code, re.IGNORECASE) for p in REDIRECT_AFTER_SUBMIT_PATTERNS) and re.search(r"(location\.|window\.location|top\.location)", js_code, re.IGNORECASE):
        risk += 0.12
        signals.append("submit handler followed by redirect logic")
        add_feature(features, "Submit flow redirects user", 0.88, "A submit handler exists together with redirect logic, a common phishing workflow pattern.")

    risk = max(0.0, min(risk, 1.0))
    decision = risk >= 0.5
    confidence = risk if decision else (1 - risk)
    confidence = round(max(0.5, min(confidence, 1.0)), 4)

    if not features:
        add_feature(features, "No strong phishing-style script behavior", max(0.55, 1 - risk), "No major redirect, obfuscation, interception, or exfiltration patterns were detected.")

    if decision:
        reason = "JavaScript shows redirect, obfuscation, or interception-like patterns."
    else:
        reason = "JavaScript behavior does not strongly indicate phishing-style abuse."

    return {
        "decision": decision,
        "confidence": confidence,
        "stake": round(confidence * 0.001, 6),
        "risk_score": round(risk, 4),
        "reason": reason,
        "signals": signals[:8],
        "top_features": sorted(features, key=lambda x: x.get("score", 0), reverse=True)[:5]
    }


def get_js_result(url):
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        html = response.text

        inline_code, external_scripts, total_script_tags = extract_js_features(html)
        return analyze_js(inline_code, external_scripts, total_script_tags)

    except Exception:
        return {
            "decision": False,
            "confidence": 0.5,
            "stake": 0.0002,
            "risk_score": 0.5,
            "reason": "JavaScript could not be fetched or analyzed.",
            "signals": ["js_fetch_failed"],
            "top_features": [{
                "label": "JavaScript analysis unavailable",
                "score": 0.5,
                "detail": "The page JavaScript could not be fetched or parsed, so the validator stayed neutral."
            }]
        }
