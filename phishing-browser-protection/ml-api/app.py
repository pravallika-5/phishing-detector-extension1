import sys
import os
from datetime import datetime
import json
from urllib.parse import urlparse

from flask import Flask, request, jsonify, render_template
import joblib
import pandas as pd
from web3 import Web3

from lexical import extract_lexical_features
from validators.html_analyzer import get_html_result
from validators.js_analyzer import get_js_result
from validators.infra_analyzer import get_infra_result
from validators.threat_intel_analyzer import get_threat_intel_result

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# =========================
# LOAD MODEL
# =========================
model = joblib.load("best_model.pkl")

MODEL_FEATURE_NAMES = list(getattr(model, "feature_names_in_", []))
MODEL_IMPORTANCES = {}

if hasattr(model, "feature_importances_"):
    try:
        MODEL_IMPORTANCES = {
            name: float(importance)
            for name, importance in zip(MODEL_FEATURE_NAMES, model.feature_importances_)
        }
    except Exception:
        MODEL_IMPORTANCES = {}


def safe_round(value, digits=4):
    try:
        return round(float(value), digits)
    except Exception:
        return None


def _ml_feature_reason(feature, value, url):
    parsed = urlparse(url)
    domain = (parsed.netloc or "").lower()

    if feature == "url_length":
        return f"URL length is {int(value)} characters."
    if feature == "domain_length":
        return f"Domain length is {int(value)} characters."
    if feature == "path_length":
        return f"Path length is {int(value)} characters."
    if feature == "query_length":
        return f"Query string length is {int(value)} characters."
    if feature == "num_dots":
        return f"The URL contains {int(value)} dot separators."
    if feature == "num_hyphens":
        return f"The URL contains {int(value)} hyphen(s)."
    if feature == "num_underscore":
        return f"The URL contains {int(value)} underscore(s)."
    if feature == "num_slash":
        return f"The URL contains {int(value)} slash characters."
    if feature == "num_question":
        return f"The URL contains {int(value)} question mark(s)."
    if feature == "num_equal":
        return f"The URL contains {int(value)} equal sign(s), indicating parameter-heavy links."
    if feature == "num_at":
        return f"The URL contains {int(value)} @ character(s)."
    if feature == "num_digits":
        return f"The URL contains {int(value)} digit(s)."
    if feature == "num_subdomains":
        return f"The host uses {int(value)} domain labels/subdomains."
    if feature == "longest_subdomain_token":
        return f"The longest domain token is {int(value)} characters."
    if feature == "avg_subdomain_length":
        return f"Average domain-token length is {safe_round(value, 1)} characters."
    if feature == "tld_length":
        return f"The top-level domain length is {int(value)} characters."
    if feature == "suspicious_tld":
        return f"The domain {domain or 'host'} uses a TLD marked suspicious by the lexical feature set."
    if feature == "domain_entropy":
        return f"Domain entropy is {safe_round(value, 2)}, showing randomness in the hostname."
    if feature == "url_entropy":
        return f"URL entropy is {safe_round(value, 2)}, showing randomness across the full URL."
    if feature == "digit_ratio":
        return f"Digits make up about {safe_round(value * 100, 1)}% of the URL."
    if feature == "letter_ratio":
        return f"Letters make up about {safe_round(value * 100, 1)}% of the URL."
    if feature == "special_char_ratio":
        return f"Special characters make up about {safe_round(value * 100, 1)}% of the URL."
    if feature == "uppercase_ratio":
        return f"Uppercase characters make up about {safe_round(value * 100, 1)}% of the URL."
    if feature == "path_depth":
        return f"The path depth is {int(value)} segments."
    if feature == "url_token_count":
        return f"The URL splits into {int(value)} lexical tokens."
    if feature == "domain_token_count":
        return f"The host splits into {int(value)} domain tokens."
    if feature == "max_token_length":
        return f"The longest token in the URL is {int(value)} characters."
    if feature == "has_ip":
        return "The URL host is an IP address instead of a normal domain."
    if feature == "has_https":
        return "The URL uses HTTPS." if value else "The URL does not use HTTPS."
    if feature == "suspicious_keyword":
        return "The URL contains suspicious words like login, verify, secure, or update."
    if feature == "brand_keyword":
        return "The URL contains brand-related words that often appear in impersonation attempts."
    if feature == "login_keyword":
        return "The URL contains the word 'login'."
    if feature == "secure_keyword":
        return "The URL contains the word 'secure'."
    if feature == "verify_keyword":
        return "The URL contains the word 'verify'."
    if feature == "consecutive_digits":
        return "The URL contains a long run of consecutive digits."
    if feature == "consecutive_consonants":
        return "The hostname contains an unusual run of consecutive consonants."

    return f"Feature '{feature}' has value {value}."


def _ml_risk_strength(feature, value):
    try:
        value = float(value)
    except Exception:
        value = 0.0

    if feature == "has_https":
        return max(0.0, 1.0 - value), max(0.0, value)

    if feature in {
        "has_ip",
        "suspicious_tld",
        "suspicious_keyword",
        "brand_keyword",
        "login_keyword",
        "secure_keyword",
        "verify_keyword",
        "consecutive_digits",
        "consecutive_consonants",
    }:
        return value, 1.0 - value

    suspicious_thresholds = {
        "url_length": (60, 140),
        "domain_length": (18, 40),
        "path_length": (20, 80),
        "query_length": (10, 60),
        "num_dots": (2, 6),
        "num_hyphens": (1, 5),
        "num_underscore": (1, 4),
        "num_slash": (3, 10),
        "num_question": (0, 2),
        "num_equal": (0, 4),
        "num_at": (0, 1),
        "num_digits": (2, 12),
        "num_subdomains": (2, 6),
        "longest_subdomain_token": (10, 30),
        "avg_subdomain_length": (6, 16),
        "tld_length": (2, 6),
        "domain_entropy": (3.0, 4.5),
        "url_entropy": (3.5, 5.0),
        "digit_ratio": (0.08, 0.35),
        "special_char_ratio": (0.10, 0.35),
        "uppercase_ratio": (0.01, 0.08),
        "path_depth": (2, 8),
        "url_token_count": (6, 18),
        "domain_token_count": (2, 6),
        "max_token_length": (15, 40),
    }

    safe_preferred = {
        "letter_ratio": (0.45, 0.85),
    }

    if feature in suspicious_thresholds:
        low, high = suspicious_thresholds[feature]
        suspicious = max(0.0, min((value - low) / max(high - low, 1e-6), 1.0))
        safe = max(0.0, 1.0 - suspicious)
        return suspicious, safe

    if feature in safe_preferred:
        low, high = safe_preferred[feature]
        safe = max(0.0, min((value - low) / max(high - low, 1e-6), 1.0))
        suspicious = max(0.0, 1.0 - safe)
        return suspicious, safe

    return 0.0, 0.0


def build_ml_top_features(url, ml_prob, features_dict, limit=5):
    candidates = []

    for feature, value in features_dict.items():
        importance = MODEL_IMPORTANCES.get(feature, 0.0)
        suspicious_strength, safe_strength = _ml_risk_strength(feature, value)

        suspicious_score = importance * suspicious_strength
        safe_score = importance * safe_strength
        reason = _ml_feature_reason(feature, value, url)

        candidates.append({
            "feature": feature,
            "value": value,
            "importance": importance,
            "suspicious_score": suspicious_score,
            "safe_score": safe_score,
            "reason": reason,
        })

    choose_suspicious = ml_prob >= 0.5
    key_name = "suspicious_score" if choose_suspicious else "safe_score"

    sorted_candidates = sorted(candidates, key=lambda x: x[key_name], reverse=True)

    top = []

    for item in sorted_candidates[:limit]:
        if item[key_name] <= 0 and item["importance"] <= 0:
            continue

        top.append({
            "label": item["feature"].replace("_", " ").title(),
            "score": safe_round(item[key_name], 4) or 0.0,
            "detail": item["reason"],
        })

    if not top:
        top = [{
            "label": "Lexical pattern summary",
            "score": 0.5,
            "detail": "The URL was scored mainly from the overall lexical pattern rather than one dominant feature.",
        }]

    return top


def build_ml_details(url, ml_prob):
    features_dict = extract_lexical_features(url)

    return {
        "probability": round(ml_prob, 4),
        "decision": bool(ml_prob >= 0.5),
        "top_features": build_ml_top_features(url, ml_prob, features_dict, limit=5),
        "feature_snapshot": {
            k: safe_round(v, 4) if isinstance(v, float) else v
            for k, v in list(features_dict.items())[:12]
        },
    }


# =========================
# BLOCKCHAIN SETUP
# =========================
w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:8545"))

contract_address = "0x5FbDB2315678afecb367f032d93F642f64180aa3"

abi_path_options = [
    os.path.join(os.path.dirname(__file__), "abi.json"),
    os.path.join(os.path.dirname(__file__), "..", "backend", "abi.json"),
]

abi = None

for path in abi_path_options:
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            abi = loaded["abi"] if isinstance(loaded, dict) and "abi" in loaded else loaded
        break

if abi is None:
    raise FileNotFoundError("abi.json not found in project folder or ../backend/")

contract = w3.eth.contract(address=contract_address, abi=abi)

account = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
private_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


# =========================
# APP INIT
# =========================
app = Flask(__name__, template_folder="templates")
history = []


# =========================
# ML
# =========================
def prepare_features(url):
    features_dict = extract_lexical_features(url)
    return pd.DataFrame([features_dict])


def predict_ml(url):
    df = prepare_features(url)
    return float(model.predict_proba(df)[0][1])


# =========================
# HELPERS
# =========================
def clamp(value, min_value, max_value):
    return max(min_value, min(float(value), max_value))


def normalize_confidence(value):
    try:
        return clamp(value, 0.0, 1.0)
    except Exception:
        return 0.0


def normalize_decision(value):
    if isinstance(value, bool):
        return value

    if isinstance(value, (int, float)):
        return bool(value)

    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "phishing", "malicious"}

    return False


def normalize_url_for_chain(raw_url):
    """
    This is the important fix.

    Blockchain should not store raw browser URLs directly.
    It should store one stable key.

    Example:
    http://gmt-tokens-web.pages.dev/
    https://gmt-tokens-web.pages.dev/
    gmt-tokens-web.pages.dev/

    all become:

    gmt-tokens-web.pages.dev
    """
    url = (raw_url or "").strip().lower()

    if not url:
        return ""

    parsed = urlparse(url if "://" in url else "http://" + url)

    host = parsed.netloc or parsed.path
    host = host.replace("www.", "").strip()

    path = parsed.path or ""

    # If URL was entered without protocol, parsed.path may contain host.
    if host == parsed.path:
        path = ""

    path = path.rstrip("/")

    normalized = host + path
    normalized = normalized.rstrip("/")

    return normalized


def calculate_effective_stake(base_stake, confidence, ml_prob):
    base = clamp(base_stake or 0.0002, 0.0001, 0.0010)
    conf = normalize_confidence(confidence)

    uncertainty = 1.0 - abs((ml_prob or 0.5) - 0.5) * 2.0
    uncertainty = clamp(uncertainty, 0.0, 1.0)

    multiplier = 0.60 + (0.25 * conf) + (0.15 * uncertainty)
    effective = base * multiplier

    return round(clamp(effective, 0.0001, 0.0010), 6)


def enrich_validator_result(name, raw, ml_prob):
    raw = raw or {}

    confidence = normalize_confidence(raw.get("confidence", 0.5))
    decision = normalize_decision(raw.get("decision", False))
    raw_stake = raw.get("stake", 0.0002)
    effective_stake = calculate_effective_stake(raw_stake, confidence, ml_prob)

    return {
        "name": name,
        "confidence": confidence,
        "decision": decision,
        "stake": effective_stake,
        "stake_raw": raw_stake,
        "reason": raw.get("reason", "No explanation provided"),
        "signals": raw.get("signals", []),
        "risk_score": raw.get("risk_score", None),
        "top_features": raw.get("top_features", []),
    }


def get_risk_band(ml_prob):
    if ml_prob >= 0.90:
        return "high"

    if ml_prob <= 0.10:
        return "low"

    return "medium"


def validator_numeric_score(v):
    if not isinstance(v, dict):
        return 0.0

    risk_score = v.get("risk_score", None)

    if risk_score is not None:
        try:
            return clamp(risk_score, 0.0, 1.0)
        except Exception:
            pass

    conf = normalize_confidence(v.get("confidence", 0.5))
    decision = normalize_decision(v.get("decision", False))

    return conf if decision else (1.0 - conf)


def compute_validator_summary(validators):
    phishing_votes = sum(int(v.get("decision", False)) for v in validators if isinstance(v, dict))
    total = len(validators)
    safe_votes = total - phishing_votes

    return {
        "total": total,
        "phishing_votes": phishing_votes,
        "safe_votes": safe_votes,
    }


def compute_hybrid_decision(ml_prob, html, js, infra, threat):
    html_score = validator_numeric_score(html)
    js_score = validator_numeric_score(js)
    infra_score = validator_numeric_score(infra)
    threat_score = validator_numeric_score(threat)

    validator_score = (
        0.30 * html_score +
        0.15 * js_score +
        0.20 * infra_score +
        0.35 * threat_score
    )

    final_score = (0.60 * ml_prob) + (0.40 * validator_score)

    html_dec = bool(html and html.get("decision"))
    js_dec = bool(js and js.get("decision"))
    infra_dec = bool(infra and infra.get("decision"))
    threat_dec = bool(threat and threat.get("decision"))

    phishing_votes = int(html_dec) + int(js_dec) + int(infra_dec) + int(threat_dec)

    if threat_dec and ml_prob >= 0.35:
        final_result = 1
        reason = "Threat intelligence feed matched and ML score was not low."
    elif ml_prob >= 0.90:
        final_result = 1
        reason = "ML score alone was extremely high."
    elif ml_prob <= 0.10:
        final_result = 0
        reason = "ML score alone was extremely low."
    elif phishing_votes >= 3 and ml_prob >= 0.45:
        final_result = 1
        reason = "Strong validator agreement with supportive ML score."
    elif final_score >= 0.68:
        final_result = 1
        reason = "Hybrid weighted score crossed the phishing threshold."
    else:
        final_result = 0
        reason = "Hybrid score stayed below phishing threshold."

    return {
        "final_result": int(final_result),
        "final_score": round(final_score, 4),
        "validator_score": round(validator_score, 4),
        "reason": reason,
    }


# =========================
# BLOCKCHAIN FUNCTIONS
# =========================
def send_finalize(url, decision, nonce):
    try:
        txn = contract.functions.finalizeDirect(url, decision).build_transaction({
            "chainId": 31337,
            "gas": 300000,
            "gasPrice": w3.to_wei("1", "gwei"),
            "nonce": nonce,
        })

        signed_txn = w3.eth.account.sign_transaction(txn, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)

        if receipt.status != 1:
            print("❌ finalizeDirect transaction reverted")
            return None

        return tx_hash.hex()

    except Exception as e:
        print("❌ finalizeDirect error:", str(e))
        return None


def send_vote(url, validator, decision, stake, nonce):
    try:
        existing = contract.functions.votes(url, validator).call()

        if existing[1] > 0:
            return None

        stake = clamp(stake, 0.0001, 0.0010)

        if stake <= 0:
            return None

        txn = contract.functions.vote(url, validator, decision).build_transaction({
            "chainId": 31337,
            "gas": 300000,
            "gasPrice": w3.to_wei("1", "gwei"),
            "nonce": nonce,
            "value": w3.to_wei(stake, "ether"),
        })

        signed_txn = w3.eth.account.sign_transaction(txn, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)

        if receipt.status != 1:
            print(f"❌ Vote transaction reverted ({validator})")
            return None

        return tx_hash.hex()

    except Exception as e:
        print(f"❌ Vote failed ({validator}):", str(e))
        return None


def finalize_url(url, nonce):
    try:
        txn = contract.functions.finalize(url).build_transaction({
            "chainId": 31337,
            "gas": 300000,
            "gasPrice": w3.to_wei("1", "gwei"),
            "nonce": nonce,
        })

        signed_txn = w3.eth.account.sign_transaction(txn, private_key)
        tx_hash = w3.eth.send_raw_transaction(signed_txn.raw_transaction)

        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)

        if receipt.status != 1:
            print("❌ Finalize transaction reverted")
            return None

        return tx_hash.hex()

    except Exception as e:
        print("❌ Finalize error:", str(e))
        return None


# =========================
# CORE DETECTION LOGIC
# =========================
def process_url(url):
    chain_url = normalize_url_for_chain(url)

    print("===================================")
    print("RAW URL:", url)
    print("CHAIN URL:", chain_url)

    # 1. CHECK BLOCKCHAIN FIRST
    try:
        finalized, result = contract.functions.checkURL(chain_url).call()
    except Exception as e:
        print("❌ Blockchain check error:", str(e))
        finalized, result = False, False

    if finalized:
        print("⚡ FOUND ON BLOCKCHAIN:", chain_url)

        return {
            "phishing": int(result),
            "source": "blockchain",
            "risk_band": "verified",
            "ml": None,
            "ml_details": None,
            "html": None,
            "js": None,
            "infra": None,
            "threat": None,
            "hybrid_score": None,
            "validator_score": None,
            "decision_reason": "Already finalized on blockchain.",
            "transactions": [],
            "final_tx": None,
            "tx": None,
            "chain_url": chain_url,
            "validator_summary": {
                "total": 0,
                "phishing_votes": 0,
                "safe_votes": 0,
            },
        }

    # 2. RUN ML
    ml_prob = predict_ml(url)
    nonce = w3.eth.get_transaction_count(account, "pending")
    risk_band = get_risk_band(ml_prob)

    print("ML Probability:", ml_prob)

    # 3. DIRECT ML PHISHING
    if ml_prob >= 0.90:
        tx = send_finalize(chain_url, True, nonce)

        print("FINAL TX:", tx)

        return {
            "phishing": 1,
            "source": "ml-high",
            "risk_band": risk_band,
            "ml": ml_prob,
            "ml_details": build_ml_details(url, ml_prob),
            "html": None,
            "js": None,
            "infra": None,
            "threat": None,
            "hybrid_score": round(ml_prob, 4),
            "validator_score": None,
            "decision_reason": "ML score exceeded direct phishing threshold.",
            "transactions": [],
            "final_tx": tx,
            "tx": tx,
            "chain_url": chain_url,
            "validator_summary": {
                "total": 0,
                "phishing_votes": 0,
                "safe_votes": 0,
            },
        }

    # 4. DIRECT ML SAFE
    if ml_prob <= 0.10:
        return {
            "phishing": 0,
            "source": "ml-low",
            "risk_band": risk_band,
            "ml": ml_prob,
            "ml_details": build_ml_details(url, ml_prob),
            "html": None,
            "js": None,
            "infra": None,
            "threat": None,
            "hybrid_score": round(ml_prob, 4),
            "validator_score": None,
            "decision_reason": "ML score fell below direct safe threshold.",
            "transactions": [],
            "final_tx": None,
            "tx": None,
            "chain_url": chain_url,
            "validator_summary": {
                "total": 0,
                "phishing_votes": 0,
                "safe_votes": 0,
            },
        }

    # 5. VALIDATORS
    domain = urlparse(url).netloc

    if not domain:
        domain = chain_url.split("/")[0]

    html_raw = get_html_result(url)
    js_raw = get_js_result(url)
    infra_raw = get_infra_result(domain)
    threat_raw = get_threat_intel_result(url)

    html = enrich_validator_result("HTML Validator", html_raw, ml_prob)
    js = enrich_validator_result("JS Behaviour Analyzer", js_raw, ml_prob)
    infra = enrich_validator_result("Infrastructure Inspector", infra_raw, ml_prob)
    threat = enrich_validator_result("Threat Intel Validator", threat_raw, ml_prob)

    hybrid = compute_hybrid_decision(ml_prob, html, js, infra, threat)

    html_vote = bool(html["decision"] and validator_numeric_score(html) >= 0.65)
    js_vote = bool(js["decision"] and validator_numeric_score(js) >= 0.70)
    infra_vote = bool(infra["decision"] and validator_numeric_score(infra) >= 0.72)
    threat_vote = bool(threat["decision"] and validator_numeric_score(threat) >= 0.80)

    txs = []

    tx1 = send_vote(chain_url, "html", html_vote, html["stake"], nonce)
    if tx1:
        txs.append({
            "validator": "html",
            "hash": tx1,
            "stake": html["stake"],
            "decision": html_vote,
        })
        nonce += 1

    tx2 = send_vote(chain_url, "js", js_vote, js["stake"], nonce)
    if tx2:
        txs.append({
            "validator": "js",
            "hash": tx2,
            "stake": js["stake"],
            "decision": js_vote,
        })
        nonce += 1

    tx3 = send_vote(chain_url, "infra", infra_vote, infra["stake"], nonce)
    if tx3:
        txs.append({
            "validator": "infra",
            "hash": tx3,
            "stake": infra["stake"],
            "decision": infra_vote,
        })
        nonce += 1

    tx4 = send_vote(chain_url, "threatintel", threat_vote, threat["stake"], nonce)
    if tx4:
        txs.append({
            "validator": "threatintel",
            "hash": tx4,
            "stake": threat["stake"],
            "decision": threat_vote,
        })
        nonce += 1

    final_tx = None
    final_result = hybrid["final_result"]

    # IMPORTANT FIX:
    # Instead of finalize(), use finalizeDirect() for successful demo storage.
    if final_result == 1:
        final_tx = send_finalize(chain_url, True, nonce)
        print("FINAL TX:", final_tx)

        # Verify immediately after writing
        try:
            verify_finalized, verify_result = contract.functions.checkURL(chain_url).call()
            print("VERIFY BLOCKCHAIN:", verify_finalized, verify_result)
        except Exception as e:
            print("❌ Verify blockchain error:", str(e))

    summary = compute_validator_summary([
        {"decision": html_vote},
        {"decision": js_vote},
        {"decision": infra_vote},
        {"decision": threat_vote},
    ])

    return {
        "phishing": final_result,
        "source": "validators",
        "risk_band": risk_band,
        "ml": ml_prob,
        "ml_details": build_ml_details(url, ml_prob),
        "html": html,
        "js": js,
        "infra": infra,
        "threat": threat,
        "hybrid_score": hybrid["final_score"],
        "validator_score": hybrid["validator_score"],
        "decision_reason": hybrid["reason"],
        "transactions": txs,
        "final_tx": final_tx,
        "tx": final_tx,
        "chain_url": chain_url,
        "validator_summary": summary,
    }


def process_url_for_evaluation(url):
    ml_prob = predict_ml(url)
    risk_band = get_risk_band(ml_prob)

    if ml_prob >= 0.90:
        return {
            "phishing": 1,
            "source": "ml-high",
            "risk_band": risk_band,
            "ml": ml_prob,
            "ml_details": build_ml_details(url, ml_prob),
            "html": None,
            "js": None,
            "infra": None,
            "threat": None,
            "hybrid_score": round(ml_prob, 4),
            "validator_score": None,
            "decision_reason": "ML score exceeded direct phishing threshold.",
            "validator_summary": {
                "total": 0,
                "phishing_votes": 0,
                "safe_votes": 0,
            },
        }

    if ml_prob <= 0.10:
        return {
            "phishing": 0,
            "source": "ml-low",
            "risk_band": risk_band,
            "ml": ml_prob,
            "ml_details": build_ml_details(url, ml_prob),
            "html": None,
            "js": None,
            "infra": None,
            "threat": None,
            "hybrid_score": round(ml_prob, 4),
            "validator_score": None,
            "decision_reason": "ML score fell below direct safe threshold.",
            "validator_summary": {
                "total": 0,
                "phishing_votes": 0,
                "safe_votes": 0,
            },
        }

    domain = urlparse(url).netloc

    html_raw = get_html_result(url)
    js_raw = get_js_result(url)
    infra_raw = get_infra_result(domain)
    threat_raw = get_threat_intel_result(url)

    html = enrich_validator_result("HTML Validator", html_raw, ml_prob)
    js = enrich_validator_result("JS Behaviour Analyzer", js_raw, ml_prob)
    infra = enrich_validator_result("Infrastructure Inspector", infra_raw, ml_prob)
    threat = enrich_validator_result("Threat Intel Validator", threat_raw, ml_prob)

    hybrid = compute_hybrid_decision(ml_prob, html, js, infra, threat)

    summary = compute_validator_summary([html, js, infra, threat])

    return {
        "phishing": hybrid["final_result"],
        "source": "validators",
        "risk_band": risk_band,
        "ml": ml_prob,
        "ml_details": build_ml_details(url, ml_prob),
        "html": html,
        "js": js,
        "infra": infra,
        "threat": threat,
        "hybrid_score": hybrid["final_score"],
        "validator_score": hybrid["validator_score"],
        "decision_reason": hybrid["reason"],
        "validator_summary": summary,
    }


# =========================
# ROUTES
# =========================
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/report")
def report():
    return render_template("report.html")


@app.route("/predict", methods=["POST"])
def predict():
    try:
        payload = request.get_json(silent=True) or {}
        url = (payload.get("url") or "").strip()

        if not url:
            return jsonify({"error": "URL is required", "phishing": 0}), 400

        result = process_url(url)

        history.append({
            "url": url,
            "chain_url": result.get("chain_url"),
            "result": result["phishing"],
            "source": result["source"],
            "time": datetime.now().strftime("%H:%M:%S"),
        })

        return jsonify(result)

    except Exception as e:
        print("❌ /predict error:", str(e))
        return jsonify({"error": str(e), "phishing": 0}), 500


@app.route("/api/check", methods=["POST"])
def check_from_ui():
    try:
        payload = request.get_json(silent=True) or {}
        url = (payload.get("url") or "").strip()

        if not url:
            return jsonify({"error": "URL is required", "phishing": 0}), 400

        result = process_url(url)

        history.append({
            "url": url,
            "chain_url": result.get("chain_url"),
            "result": result["phishing"],
            "source": result["source"],
            "time": datetime.now().strftime("%H:%M:%S"),
        })

        return jsonify(result)

    except Exception as e:
        print("❌ /api/check error:", str(e))
        return jsonify({"error": str(e), "phishing": 0}), 500


@app.route("/api/history")
def get_history():
    return jsonify(history[-20:])


if __name__ == "__main__":
    app.run(port=5000, debug=True)