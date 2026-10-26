document.getElementById('scan-btn').addEventListener('click', async () => {
    const statusText = document.getElementById('status-text');
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tab || !tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("edge://") || tab.url.startsWith("about:")) {
        statusText.innerText = "系统页面无需扫描";
        return;
    }

    statusText.innerText = "正在读取内容...";

    try {
        // 执行脚本获取 HTML
        const injectionResults = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            func: () => document.documentElement.outerHTML
        });

        if (!injectionResults || !injectionResults[0]) {
            throw new Error("无法读取页面内容");
        }

        const htmlContent = injectionResults[0].result;
        statusText.innerText = "AI 深度检测中...";

        // 发送给后台
        chrome.runtime.sendMessage({
            action: "START_SCAN",
            url: tab.url,
            html: htmlContent,
            tabId: tab.id
        }, (response) => {
            if (chrome.runtime.lastError) {
                statusText.innerText = "后端未连接";
                return;
            }

            if (response.status === "danger") {
                statusText.innerText = "🚨 发现威胁";
                alert(`🚨 警告：AI 检测到该页面风险极高，已被拦截！`);
            } else {
                statusText.innerText = "页面安全";
                alert("✅ 检测通过，页面安全。");
            }
        });

    } catch (err) {
        console.error("脚本注入失败:", err);
        statusText.innerText = "扫描失败: 权限不足";
    }
});