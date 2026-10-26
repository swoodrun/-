// content.js — 使用 Shadow DOM 隔离样式，防止被目标页面 CSS 污染

// ── 1. 创建宿主元素并附加 Shadow DOM ──────────────────────────────────────────
const host = document.createElement('div');
host.id = 'wangan-shield-host';
// 宿主本身只需要撑满全屏，其余样式全在 Shadow DOM 内部
Object.assign(host.style, {
    position: 'fixed',
    top: '0', left: '0',
    width: '100vw', height: '100vh',
    zIndex: '2147483647',
    display: 'none',
    pointerEvents: 'none'   // 隐藏时不拦截鼠标事件
});
document.documentElement.appendChild(host);

const shadow = host.attachShadow({ mode: 'closed' });

// ── 2. 在 Shadow DOM 内写入完整 CSS（与外部完全隔离）─────────────────────────
const style = document.createElement('style');
style.textContent = `
    :host-context(body) * { box-sizing: border-box; }

    .overlay {
        width: 100vw; height: 100vh;
        display: flex; flex-direction: column;
        justify-content: center; align-items: center;
        background: rgba(10, 10, 10, 0.97);
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        text-align: center;
        pointer-events: all;
    }

    .container {
        border: 2px solid #ff4d4d;
        padding: 40px 48px;
        max-width: 560px;
        width: 90%;
        background: #0a0a0a;
        box-shadow: 0 0 30px rgba(255,77,77,0.6);
        border-radius: 8px;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 0;
    }

    .icon {
        font-size: 64px;
        line-height: 1;
        margin-bottom: 16px;
    }

    .title {
        font-size: 24px;
        font-weight: bold;
        color: #ff4d4d;
        margin: 0 0 12px;
        line-height: 1.3;
    }

    .reason {
        font-size: 14px;
        color: #cccccc;
        margin: 0 0 28px;
        line-height: 1.7;
        word-break: break-all;
    }

    .btn-row {
        display: flex;
        flex-direction: row;
        gap: 12px;
        justify-content: center;
        flex-wrap: wrap;
    }

    .btn {
        background: transparent;
        border: 1px solid #ff4d4d;
        color: #ff4d4d;
        padding: 10px 28px;
        font-size: 14px;
        cursor: pointer;
        border-radius: 4px;
        transition: background 0.2s, color 0.2s;
        white-space: nowrap;
        font-family: inherit;
    }

    .btn:hover  { background: #ff4d4d; color: #000; }
    .btn.muted  { border-color: #555; color: #555; }
    .btn.muted:hover { background: #555; color: #fff; }

    /* 扫描线动画 */
    .scanner {
        position: fixed;
        left: 0; width: 100%; height: 2px;
        background: rgba(255,77,77,0.35);
        box-shadow: 0 0 10px #ff4d4d;
        animation: scan 3s linear infinite;
        pointer-events: none;
    }
    .scanner.delay { animation-delay: 1.5s; }

    @keyframes scan {
        0%   { top: 0; }
        100% { top: 100vh; }
    }
`;
shadow.appendChild(style);

// ── 3. 在 Shadow DOM 内构建 HTML 结构 ─────────────────────────────────────────
const overlayEl = document.createElement('div');
overlayEl.className = 'overlay';
overlayEl.innerHTML = `
    <div class="scanner"></div>
    <div class="container">
        <div class="icon">⚠️</div>
        <p class="title">访问受限：检测到安全风险</p>
        <p class="reason" id="reason-text">该页面已被 AI 引擎识别为潜在的钓鱼网站，请立即离开。</p>
        <div class="btn-row">
            <button class="btn" id="back-btn">立即离开</button>
            <button class="btn muted" id="ignore-btn">我已知晓风险，继续访问</button>
        </div>
    </div>
    <div class="scanner delay"></div>
`;
shadow.appendChild(overlayEl);

// ── 4. 按钮事件 ───────────────────────────────────────────────────────────────
shadow.getElementById('back-btn').addEventListener('click', () => {
    window.history.back();
});

shadow.getElementById('ignore-btn').addEventListener('click', () => {
    host.style.display = 'none';
});

// ── 5. 监听 background.js 的拦截指令 ─────────────────────────────────────────
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "BLOCK_PAGE") {
        const reasonEl = shadow.getElementById('reason-text');
        if (reasonEl) {
            reasonEl.innerText = `风险评估：${request.reason || '未知风险'}`;
        }
        host.style.display = 'block';
        sendResponse({ received: true });
    }
});
