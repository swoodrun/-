chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "START_SCAN") {
        console.log("收到扫描请求:", request.url);

        // 1. 过滤非法页面
        if (!request.url || request.url.startsWith("chrome://") || request.url.startsWith("edge://") || request.url.startsWith("about:")) {
            sendResponse({ status: "safe", reason: "系统安全页面" });
            return true;
        }

        // 2. 发起异步请求
        fetch('http://127.0.0.1:8000/predict', {  // 后端接口地址
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                url: request.url,
                html: request.html // 关键：把 content.js 爬到的 HTML 发给后端
            })
        })
        .then(response => {
            if (!response.ok) throw new Error("服务器响应异常");
            return response.json();
        })
        .then(data => {
            console.log("后端分析结果:", data);

            if (data && data.is_phishing === true) {
                chrome.tabs.sendMessage(request.tabId, {
                    action: "BLOCK_PAGE",
                    reason: data.reason || "未知风险"
                }).catch(err => {
                    console.warn("拦截指令推送失败:", err.message);
                });
            }

            // 回复给 popup.js
            sendResponse({
                status: data.is_phishing ? "danger" : "safe",
                reason: data.reason || ""
            });
        })
        .catch(err => {
            console.error("处理出错:", err);
            sendResponse({ status: "error", msg: "连接后端失败或数据解析错误" });
        });

        return true;
    }
});