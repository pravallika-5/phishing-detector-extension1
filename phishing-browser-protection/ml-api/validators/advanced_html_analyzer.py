import re
from bs4 import BeautifulSoup
from urllib.parse import urlparse


# -----------------------------
# 1. FORM ACTION MISMATCH
# -----------------------------
def form_action_mismatch(soup, domain):

    forms = soup.find_all("form")
    if not forms:
        return 0

    mismatch_count = 0

    for form in forms:
        action = form.get("action")

        if action and domain not in action:
            mismatch_count += 1

    return mismatch_count / len(forms)


# -----------------------------
# 2. SENSITIVE INPUT DETECTION (IMPROVED)
# -----------------------------
def sensitive_input_score(soup):

    inputs = soup.find_all("input")

    if not inputs:
        return 0

    count = 0

    for inp in inputs:
        inp_type = str(inp.get("type")).lower()

        if inp_type in ["password", "email", "tel", "number"]:
            count += 1

    return count / len(inputs)


# -----------------------------
# 3. BRAND MISMATCH (IMPROVED)
# -----------------------------
BRANDS = ["paypal", "amazon", "google", "facebook", "netflix", "shopee"]

def brand_mismatch(soup, domain):

    text = soup.get_text().lower()
    html = str(soup).lower()

    found = []

    for b in BRANDS:
        if b in text or b in html:
            found.append(b)

    if not found:
        return 0

    mismatch = sum(1 for b in found if b not in domain)

    return mismatch / len(found)


# -----------------------------
# 4. DOM STRUCTURE ANALYSIS
# -----------------------------
def dom_structure_score(soup):

    hidden = soup.find_all("input", {"type": "hidden"})
    iframes = soup.find_all("iframe")

    score = 0

    if len(hidden) > 5:
        score += 1

    if len(iframes) > 2:
        score += 1

    return score / 2


# -----------------------------
# 5. JS BEHAVIOR
# -----------------------------
def js_behavior_score(html):

    score = 0

    if "window.location" in html:
        score += 1

    if re.search(r"\\x[0-9a-fA-F]{2}", html):
        score += 1

    return score / 2


# -----------------------------
# 6. EXTERNAL LINK RATIO
# -----------------------------
def external_link_ratio(soup, domain):

    links = soup.find_all("a")

    if not links:
        return 0

    external = 0

    for link in links:
        href = link.get("href")

        if href and href.startswith("http") and domain not in href:
            external += 1

    return external / len(links)


# -----------------------------
# 🔥 NEW FIXES (HIGH IMPACT)
# -----------------------------

# 7. Suspicious domain keywords
def suspicious_domain_score(domain):

    suspicious_keywords = ["login", "secure", "verify", "account", "update"]

    score = 0

    for word in suspicious_keywords:
        if word in domain:
            score += 1

    return score / len(suspicious_keywords)


# 8. Low content detection
def low_content_score(html):

    if len(html) < 30000:
        return 1

    return 0


# 9. Isolated form detection
def isolated_form_score(soup):

    forms = soup.find_all("form")
    links = soup.find_all("a")

    if len(forms) > 0 and len(links) < 2:
        return 1

    return 0


# -----------------------------
# 🚀 FINAL COMBINED FUNCTION
# -----------------------------
def advanced_html_score(html, url):

    if not html:
        return 0.5

    soup = BeautifulSoup(html, "html.parser")
    domain = urlparse(url).netloc

    f1 = form_action_mismatch(soup, domain)
    f2 = sensitive_input_score(soup)
    f3 = brand_mismatch(soup, domain)
    f4 = dom_structure_score(soup)
    f5 = js_behavior_score(html)
    f6 = external_link_ratio(soup, domain)

    f7 = suspicious_domain_score(domain)
    f8 = low_content_score(html)
    f9 = isolated_form_score(soup)

    print("\n--- ADVANCED HTML ANALYSIS ---")
    print("Form mismatch:", f1)
    print("Sensitive inputs:", f2)
    print("Brand mismatch:", f3)
    print("DOM structure:", f4)
    print("JS behavior:", f5)
    print("External links:", f6)
    print("Suspicious domain:", f7)
    print("Low content:", f8)
    print("Isolated form:", f9)

    # 🔥 FINAL SCORE (MORE POWERFUL NOW)
    final_score = (f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9) / 9

    return final_score