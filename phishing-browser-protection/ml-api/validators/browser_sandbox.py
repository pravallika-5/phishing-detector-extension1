import requests
from validators.advanced_html_analyzer import advanced_html_score

API_KEY = "2UDZmH1wcsYyQiIb6f365d692001458d7a77024418a55c2a4"


def get_browserless_html(url):

    endpoint = f"https://chrome.browserless.io/content?token={API_KEY}"

    payload = {
        "url": url,
        "gotoOptions": {
            "waitUntil": "domcontentloaded",
            "timeout": 10000
        }
    }

    print("\n--- BROWSERLESS DEBUG START ---")
    print("Sending URL:", url)

    try:
        response = requests.post(endpoint, json=payload, timeout=30)

        print("Status Code:", response.status_code)

        if response.status_code == 200:
            print("✅ Browser executed successfully")
            print("HTML length:", len(response.text))
            print("--- END ---\n")
            return response.text

        else:
            print("❌ Browser error occurred")
            print("Response:", response.text[:200])  # show partial
            print("--- END ---\n")
            return None

    except Exception as e:
        print("❌ Request failed:", e)
        print("--- END ---\n")
        return None


if __name__ == "__main__":
    test_url = "https://shopeentregas.operadora.inc/tax-card"
    html = get_browserless_html(test_url)
    score = advanced_html_score(html, test_url)
    print("Advanced HTML Score:", score)

