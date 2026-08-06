import os
import requests

SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")


def get_threat_intel_result(url):
    if not SAFE_BROWSING_API_KEY:
        return {
            "decision": False,
            "confidence": 0.5,
            "stake": 0.0002,
            "risk_score": 0.5,
            "reason": "Safe Browsing API key not configured.",
            "signals": ["safe_browsing_key_missing"],
            "top_features": [{
                "label": "Threat feed unavailable",
                "score": 0.5,
                "detail": "Google Safe Browsing API key is missing, so threat-intel evidence is neutral for this scan."
            }]
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={SAFE_BROWSING_API_KEY}"
    )

    payload = {
        "client": {
            "clientId": "phishing-browser-protection",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=10)
        response.raise_for_status()
        data = response.json()

        matches = data.get("matches", [])

        if matches:
            threat_types = sorted(set(
                match.get("threatType", "UNKNOWN") for match in matches
            ))
            return {
                "decision": True,
                "confidence": 0.95,
                "stake": 0.00095,
                "risk_score": 0.95,
                "reason": "Threat intelligence feed flagged this URL.",
                "signals": [f"Safe Browsing matched: {', '.join(threat_types)}"],
                "top_features": [{
                    "label": "Safe Browsing match found",
                    "score": 0.98,
                    "detail": f"Google Safe Browsing matched the URL against: {', '.join(threat_types)}."
                }]
            }

        return {
            "decision": False,
            "confidence": 0.75,
            "stake": 0.0005,
            "risk_score": 0.20,
            "reason": "Threat intelligence feed did not flag this URL.",
            "signals": ["no Safe Browsing match"],
            "top_features": [{
                "label": "No Safe Browsing match",
                "score": 0.8,
                "detail": "The URL was checked against Google Safe Browsing and was not present in the returned matches."
            }]
        }

    except requests.HTTPError as e:
        return {
            "decision": False,
            "confidence": 0.5,
            "stake": 0.0002,
            "risk_score": 0.5,
            "reason": f"Safe Browsing HTTP error: {str(e)}",
            "signals": ["safe_browsing_http_error"],
            "top_features": [{
                "label": "Threat-intel HTTP error",
                "score": 0.5,
                "detail": f"The Safe Browsing request failed with an HTTP error: {str(e)}."
            }]
        }

    except Exception as e:
        return {
            "decision": False,
            "confidence": 0.5,
            "stake": 0.0002,
            "risk_score": 0.5,
            "reason": f"Threat intelligence lookup failed: {str(e)}",
            "signals": ["threat_intel_lookup_failed"],
            "top_features": [{
                "label": "Threat-intel lookup failed",
                "score": 0.5,
                "detail": f"Threat-intelligence lookup could not complete: {str(e)}."
            }]
        }
