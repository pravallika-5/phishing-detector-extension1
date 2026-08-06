// ===============================
// PHISHGUARD EXTENSION BACKGROUND
// Restores original detection flow + fixes Warning buttons
// ===============================

const allowOnce = new Set();
const processedTabs = new Set();
const lastSafeUrlByTab = new Map();
const blockedInfoByTab = new Map();

function isInternalUrl(url) {
    return (
        !url ||
        url.startsWith("chrome://") ||
        url.startsWith("chrome-extension://") ||
        url.startsWith("edge://") ||
        url.startsWith("about:")
    );
}

function normalizeUrl(url) {
    if (!url) return "";
    const trimmed = String(url).trim();
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    return "http://" + trimmed;
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status !== "complete") return;

    const url = tab.url;
    if (isInternalUrl(url)) return;

    // Do not analyze our warning page itself
    if (url.includes("/warning.html")) return;

    const normalizedUrl = normalizeUrl(url);

    // If user clicked Proceed Anyway, allow only this exact URL once
    if (allowOnce.has(normalizedUrl)) {
        console.log("Allowed once:", normalizedUrl);
        allowOnce.delete(normalizedUrl);
        lastSafeUrlByTab.set(tabId, normalizedUrl);
        return;
    }

    const key = tabId + "_" + normalizedUrl;
    if (processedTabs.has(key)) {
        console.log("Duplicate request blocked:", normalizedUrl);
        return;
    }
    processedTabs.add(key);

    console.log("Checking URL:", normalizedUrl);

    try {
        const res = await fetch("http://localhost:5000/predict", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: normalizedUrl })
        });

        const text = await res.text();
        console.log("RAW RESPONSE:", text);

        let data;
        try {
            data = JSON.parse(text);
        } catch (e) {
            console.error("Backend returned non-JSON:", text);
            return;
        }

        if (data.error) {
            console.error("Backend error:", data.error);
            return;
        }

        if (Number(data.phishing) === 1) {
            console.log("Phishing detected!");

            const txHash = data.tx || data.final_tx || data.transaction_hash || data.transactions?.[0] || "";
            const previousSafeUrl = lastSafeUrlByTab.get(tabId) || "";

            blockedInfoByTab.set(tabId, {
                blockedUrl: normalizedUrl,
                previousSafeUrl,
                txHash
            });

            const warningPage = chrome.runtime.getURL(
                "warning.html" +
                "?url=" + encodeURIComponent(normalizedUrl) +
                "&tabId=" + encodeURIComponent(String(tabId)) +
                "&prev=" + encodeURIComponent(previousSafeUrl) +
                "&tx=" + encodeURIComponent(txHash)
            );

            chrome.tabs.update(tabId, { url: warningPage });
            return;
        }

        // Only confirmed-safe pages become Go Back target
        lastSafeUrlByTab.set(tabId, normalizedUrl);

    } catch (err) {
        console.error("Fetch error. Is Flask running on http://localhost:5000 ?", err);
    }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || !msg.type) return;

    const tabId = Number(msg.tabId);
    const safeTabId = Number.isFinite(tabId) ? tabId : sender?.tab?.id;

    if (msg.type === "PROCEED") {
        const targetUrl = normalizeUrl(msg.url);
        if (!targetUrl || !safeTabId) return;

        allowOnce.add(targetUrl);
        chrome.tabs.update(safeTabId, { url: targetUrl });
        sendResponse?.({ ok: true });
        return true;
    }

    if (msg.type === "GO_BACK") {
        const previousSafeUrl = msg.prev || blockedInfoByTab.get(safeTabId)?.previousSafeUrl || "";

        if (previousSafeUrl) {
            chrome.tabs.update(safeTabId, { url: previousSafeUrl });
        } else {
            chrome.tabs.goBack(safeTabId, () => {
                if (chrome.runtime.lastError) {
                    chrome.tabs.update(safeTabId, { url: "http://127.0.0.1:5000/" });
                }
            });
        }

        sendResponse?.({ ok: true });
        return true;
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    lastSafeUrlByTab.delete(tabId);
    blockedInfoByTab.delete(tabId);
});
