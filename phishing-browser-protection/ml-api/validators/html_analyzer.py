import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "bank", "secure", "password",
    "update", "signin", "wallet", "otp", "confirm", "credit card"
]

CREDENTIAL_KEYWORDS = [
    "user", "username", "email", "login", "phone", "mobile",
    "password", "passcode", "otp", "card", "cvv", "pin"
]

SUSPICIOUS_SUBMIT_WORDS = [
    "login", "sign in", "verify", "continue", "unlock",
    "confirm", "submit", "update", "next"
]

BRAND_WORDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "whatsapp", "bank", "sbi", "icici", "hdfc"
]


def fetch_html(url):
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
        return response.text
    except Exception:
        return None


def normalize_domain(value):
    try:
        netloc = urlparse(value).netloc.lower()
        return netloc.replace("www.", "")
    except Exception:
        return ""


def is_suspicious_form_action(action, page_url):
    if not action:
        return True, "empty form action"

    action_lower = action.strip().lower()

    if action_lower.startswith("javascript:"):
        return True, "javascript form action"

    if action_lower.startswith("mailto:"):
        return True, "mailto form action"

    absolute_action = urljoin(page_url, action)
    page_domain = normalize_domain(page_url)
    action_domain = normalize_domain(absolute_action)

    if action_domain and action_domain != page_domain:
        return True, f"form submits to different domain ({action_domain})"

    return False, None


def add_feature(features, label, score, detail):
    features.append({
        "label": label,
        "score": round(min(max(score, 0.0), 1.0), 4),
        "detail": detail
    })


def analyze_html(url, html):
    if not html:
        return {
            "decision": False,
            "confidence": 0.5,
            "stake": 0.0002,
            "risk_score": 0.5,
            "reason": "HTML could not be fetched, so only neutral confidence was assigned.",
            "signals": ["fetch_failed"],
            "top_features": [{
                "label": "HTML fetch unavailable",
                "score": 0.5,
                "detail": "The page blocked or failed HTML retrieval, so no page-structure evidence could be computed."
            }]
        }

    soup = BeautifulSoup(html, "html.parser")
    page_text = soup.get_text(" ", strip=True).lower()
    page_domain = normalize_domain(url)

    risk = 0.0
    signals = []
    features = []

    forms = soup.find_all("form")
    password_inputs = soup.find_all("input", {"type": "password"})
    hidden_inputs = soup.find_all("input", {"type": "hidden"})
    iframes = soup.find_all("iframe")

    credential_inputs = 0
    suspicious_form_action_found = False
    suspicious_form_reasons = []
    login_submit_found = False

    for form in forms:
        action = (form.get("action") or "").strip()
        bad_action, reason = is_suspicious_form_action(action, url)
        if bad_action:
            suspicious_form_action_found = True
            suspicious_form_reasons.append(reason)
            if reason:
                signals.append(reason)

        form_inputs = form.find_all("input")
        for inp in form_inputs:
            name = (inp.get("name") or "").lower()
            field_type = (inp.get("type") or "").lower()
            placeholder = (inp.get("placeholder") or "").lower()

            if field_type in ["password", "email", "tel"]:
                credential_inputs += 1
            elif any(keyword in name for keyword in CREDENTIAL_KEYWORDS):
                credential_inputs += 1
            elif any(keyword in placeholder for keyword in CREDENTIAL_KEYWORDS):
                credential_inputs += 1

        submit_buttons = form.find_all(["button", "input"])
        for btn in submit_buttons:
            text = btn.get_text(" ", strip=True).lower() if hasattr(btn, "get_text") else ""
            value = (btn.get("value") or "").lower()
            combined = f"{text} {value}".strip()
            if any(word in combined for word in SUSPICIOUS_SUBMIT_WORDS):
                login_submit_found = True
                risk += 0.08
                signals.append("suspicious submit wording")
                add_feature(features, "Login-like submit wording", 0.58, f"A form button uses wording such as '{combined[:60] or 'submit'}', which is common on credential-collection pages.")
                break

    if forms:
        risk += 0.10
        signals.append(f"{len(forms)} form(s) detected")
        add_feature(features, "Forms present on page", min(0.45 + (len(forms) * 0.05), 0.7), f"The page contains {len(forms)} form(s), which makes HTML credential checks relevant.")

    if password_inputs:
        risk += 0.25
        signals.append("password input present")
        add_feature(features, "Password field present", 0.9, f"Detected {len(password_inputs)} password input field(s), a strong credential-harvesting indicator.")

    if suspicious_form_action_found:
        risk += 0.30
        reason = suspicious_form_reasons[0] if suspicious_form_reasons else "suspicious form action"
        add_feature(features, "Suspicious form destination", 0.95, f"At least one form action looked unsafe: {reason}.")

    if credential_inputs >= 2:
        risk += 0.15
        signals.append(f"{credential_inputs} credential-related fields found")
        add_feature(features, "Multiple credential-related inputs", min(0.55 + credential_inputs * 0.05, 0.88), f"Detected {credential_inputs} credential-related fields such as email, phone, OTP, or password.")

    if password_inputs and len(hidden_inputs) >= 2:
        risk += 0.10
        signals.append("password + multiple hidden inputs")
        add_feature(features, "Password field with hidden inputs", 0.72, f"The page combines password entry with {len(hidden_inputs)} hidden field(s), often used for redirects or tracking state.")

    if iframes:
        risk += 0.08
        signals.append(f"{len(iframes)} iframe(s) present")
        add_feature(features, "Embedded iframe content", min(0.45 + len(iframes) * 0.05, 0.72), f"Found {len(iframes)} iframe(s), which can be used to embed fake or external login panels.")

    suspicious_hits = [word for word in SUSPICIOUS_WORDS if word in page_text]
    if suspicious_hits:
        risk += min(0.15, 0.025 * len(suspicious_hits))
        hit_text = ", ".join(sorted(set(suspicious_hits))[:6])
        signals.append("suspicious keywords: " + hit_text)
        add_feature(features, "Sensitive login keywords in page text", min(0.5 + 0.04 * len(suspicious_hits), 0.82), f"Page text contains phishing-related terms like {hit_text}.")

    title = soup.title.string.lower().strip() if soup.title and soup.title.string else ""
    if any(word in title for word in ["login", "verify", "secure", "bank", "wallet"]):
        risk += 0.07
        signals.append("suspicious page title")
        add_feature(features, "Login-style page title", 0.55, f"The title '{title[:70]}' looks like a verification or sign-in page.")

    brand_hits = [brand for brand in BRAND_WORDS if brand in page_text or brand in title]
    if brand_hits and page_domain and not any(brand in page_domain for brand in brand_hits):
        risk += 0.18
        brand_preview = ", ".join(sorted(set(brand_hits))[:4])
        signals.append("brand wording does not match domain")
        add_feature(features, "Brand words do not match domain", 0.9, f"The page references {brand_preview}, but the actual domain is {page_domain}.")

    anchors = soup.find_all("a", href=True)
    external_links = 0
    for a in anchors:
        href = urljoin(url, a.get("href"))
        href_domain = normalize_domain(href)
        if href_domain and href_domain != page_domain:
            external_links += 1

    if len(anchors) > 0:
        ext_ratio = external_links / len(anchors)
        if ext_ratio > 0.6:
            risk += 0.08
            signals.append("high external link ratio")
            add_feature(features, "High external-link ratio", min(0.45 + ext_ratio * 0.35, 0.82), f"{external_links} out of {len(anchors)} links point outside the page domain.")

    risk = max(0.0, min(risk, 1.0))
    decision = risk >= 0.45
    confidence = risk if decision else (1 - risk)
    confidence = round(max(0.5, min(confidence, 1.0)), 4)

    if not features:
        add_feature(features, "No strong phishing HTML patterns", max(0.55, 1 - risk), "The fetched HTML did not show strong credential-harvesting structure.")

    reason = (
        "HTML structure strongly suggests credential harvesting or phishing behavior."
        if decision
        else "HTML structure does not strongly indicate credential harvesting."
    )

    return {
        "decision": decision,
        "confidence": confidence,
        "stake": round(confidence * 0.001, 6),
        "risk_score": round(risk, 4),
        "reason": reason,
        "signals": signals[:10],
        "top_features": sorted(features, key=lambda x: x.get("score", 0), reverse=True)[:5]
    }


def get_html_result(url):
    html = fetch_html(url)
    return analyze_html(url, html)
