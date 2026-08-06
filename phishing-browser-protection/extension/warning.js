window.addEventListener("DOMContentLoaded", () => {
    const params = new URLSearchParams(window.location.search);

    const url = params.get("url") || "";
    const prev = params.get("prev") || "";
    const tabId = Number(params.get("tabId"));
    const tx = params.get("tx") || "";

    let displayUrl = url;
    try {
        displayUrl = new URL(url).hostname;
    } catch (e) {}

    const urlBox = document.getElementById("url");
    const txBox = document.getElementById("tx");
    const backBtn = document.getElementById("backBtn");
    const proceedBtn = document.getElementById("proceedBtn");
    const reportBtn = document.getElementById("reportBtn");

    urlBox.textContent = "Blocked site: " + displayUrl;
    if (tx) txBox.textContent = "Blockchain Tx: " + tx;

    backBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({
            type: "GO_BACK",
            tabId,
            prev
        });
    });

    proceedBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({
            type: "PROCEED",
            tabId,
            url
        });
    });

    reportBtn.addEventListener("click", () => {
        const dashboardUrl = "http://127.0.0.1:5000/?url=" + encodeURIComponent(url);
        chrome.tabs.create({ url: dashboardUrl });
    });
});
