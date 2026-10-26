"""
main.py（多层检测版）
检测层次（按顺序执行）：
  第1层：本地黑名单快查
  第2层：白名单快速放行
  第3层：Google Safe Browsing
  第4层：ML特征检测
  第5层：品牌仿冒检测
  第6层：视觉OCR审计
  可选：在 blacklist.json 中维护本地黑名单域名列表，格式：["evil.com", "phish.net"]
"""

import os
import json
import asyncio
import joblib

import httpx
import pytesseract
import uvicorn
from PIL import Image
from io import BytesIO
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from contextlib import asynccontextmanager
from playwright.async_api import async_playwright

from features import extract_features, check_visual_inconsistency

# 配置区（修改这里）
pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'

GOOGLE_SAFE_BROWSING_KEY = "AIzaSyCd1SjuHAttNEBwILR8cSwMjAS_yBwdmbU"  # 留空则跳过此层检测
GOOGLE_SB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

MODEL_PATH     = "phishing_model.joblib"
COLUMNS_PATH   = "feature_columns.joblib"
BLACKLIST_PATH = "blacklist.json"

# 白名单
WHITE_LIST = [
    "google.com", "baidu.com", "github.com", "whu.edu.cn",
    "bilibili.com", "kaggle.com", "wikipedia.org", "microsoft.com",
    "apple.com", "amazon.com", "youtube.com", "twitter.com",
]

# 品牌仿冒词库（品牌关键词 → 官方域名，可完善）
BRAND_MAP = {
    "支付宝":   "alipay.com",
    "微信":     "weixin.qq.com",
    "工商银行": "icbc.com.cn",
    "招商银行": "cmbchina.com",
    "建设银行": "ccb.com",
    "农业银行": "abchina.com",
    "京东":     "jd.com",
    "淘宝":     "taobao.com",
    "天猫":     "tmall.com",
    "paypal":   "paypal.com",
    "apple id": "apple.com",
    "icloud":   "icloud.com",
    "amazon":   "amazon.com",
    "facebook": "facebook.com",
    "instagram":"instagram.com",
}

# 全局变量
model = None
feature_columns = None
local_blacklist: set = set()


class UrlRequest(BaseModel):
    url: str
    html: str = None


# 工具函数

def get_domain(url: str) -> str:
    """提取纯域名，去掉 www. 前缀"""
    try:
        netloc = urlparse(url).netloc.lower()
        return netloc[4:] if netloc.startswith("www.") else netloc
    except Exception:
        return ""


def build_result(url, is_phishing, prob, reason, layer,
                 visual_alert=False, detected_words=None):
    """统一返回格式"""
    return {
        "url": url,
        "is_phishing": bool(is_phishing),
        "confidence": f"{prob:.2%}",
        "reason": reason,
        "detection_layer": layer,
        "visual_evidence": {
            "alert": visual_alert,
            "detected_keywords": detected_words or []
        }
    }


# 第3层：Google Safe Browsing

async def check_google_safe_browsing(url: str) -> tuple:
    """ 查询 Google Safe Browsing API v4。返回 (是否危险, 威胁类型描述)，API Key 未配置或请求失败时静默跳过，不影响其他层。
    """
    if not GOOGLE_SAFE_BROWSING_KEY or GOOGLE_SAFE_BROWSING_KEY.startswith("在此"):
        return False, ""

    payload = {
        "client": {
            "clientId": "wangan-shield",
            "clientVersion": "2.0"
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

    threat_labels = {
        "MALWARE":                         "恶意软件",
        "SOCIAL_ENGINEERING":              "钓鱼/社会工程攻击",
        "UNWANTED_SOFTWARE":               "不受欢迎软件",
        "POTENTIALLY_HARMFUL_APPLICATION": "潜在有害应用",
    }

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.post(
                f"{GOOGLE_SB_URL}?key={GOOGLE_SAFE_BROWSING_KEY}",
                json=payload
            )
        if r.status_code != 200:
            print(f"⚠️  Google SB 响应异常: {r.status_code}")
            return False, ""

        matches = r.json().get("matches", [])
        if not matches:
            return False, ""

        threat_type = matches[0].get("threatType", "UNKNOWN")
        label = threat_labels.get(threat_type, threat_type)
        return True, f"Google 安全浏览数据库命中：{label}"

    except Exception as e:
        print(f"⚠️  Google Safe Browsing 查询失败（跳过）: {e}")
        return False, ""


# 第5层：品牌仿冒检测

def check_brand_spoofing(url: str, ocr_text: str, html_content: str) -> tuple:
    """
    检测页面内容声称是某品牌，但域名不是该品牌官网。
    这是钓鱼网站最常见的手法（如用 alipay-login.com 伪装支付宝）。
    """
    domain = get_domain(url)
    content = (ocr_text + " " + (html_content or "")).lower()

    for brand, official_domain in BRAND_MAP.items():
        if brand.lower() in content:
            if official_domain not in domain:
                return True, (
                    f"品牌仿冒检测：页面内容涉及【{brand}】"
                    f"但域名（{domain}）并非官方域名（{official_domain}）"
                )
    return False, ""


# 第6层：视觉 OCR 审计

async def perform_visual_scan(url: str) -> tuple:
    """
    使用无头浏览器渲染页面，截图后 OCR 提取文字。
    返回 (ocr_text, rendered_html)，失败时返回空字符串。
    """
    async with async_playwright() as p:
        browser = None
        try:
            browser = await p.chromium.launch(headless=True)
            context = await browser.new_context(
                user_agent=(
                    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                    'AppleWebKit/537.36 (KHTML, like Gecko) '
                    'Chrome/120.0.0.0 Safari/537.36'
                )
            )
            page = await context.new_page()
            await page.goto(url, timeout=20000, wait_until="networkidle")
            await asyncio.sleep(1)

            screenshot_bytes = await page.screenshot(full_page=False)
            final_html = await page.content()

            img = Image.open(BytesIO(screenshot_bytes))
            ocr_text = pytesseract.image_to_string(img, lang='chi_sim+eng')
            return ocr_text, final_html

        except Exception as e:
            print(f"⚠️  视觉扫描失败 [{url}]: {e}")
            return "", ""
        finally:
            if browser:
                await browser.close()


# 启动/关闭生命周期

@asynccontextmanager
async def lifespan(app: FastAPI):
    global model, feature_columns, local_blacklist

    # 加载 ML 模型
    if os.path.exists(MODEL_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            print(f"✅ 模型加载成功: {MODEL_PATH}")
        except Exception as e:
            print(f"❌ 模型加载失败: {e}")
    else:
        print(f"⚠️  找不到模型文件 {MODEL_PATH}，请先运行 train_realtime.py")

    # 加载特征列顺序
    if os.path.exists(COLUMNS_PATH):
        try:
            feature_columns = joblib.load(COLUMNS_PATH)
            print(f"🔒 特征顺序加载成功: {len(feature_columns)} 维")
        except Exception as e:
            print(f"❌ 特征列文件加载失败: {e}")
    else:
        print(f"⚠️  找不到特征列文件 {COLUMNS_PATH}，请先运行 train_realtime.py")

    # 加载本地黑名单
    if os.path.exists(BLACKLIST_PATH):
        try:
            with open(BLACKLIST_PATH, "r", encoding="utf-8") as f:
                local_blacklist = set(json.load(f))
            print(f"🚫 本地黑名单加载成功: {len(local_blacklist)} 条")
        except Exception as e:
            print(f"⚠️  黑名单加载失败（跳过）: {e}")
    else:
        print(f"ℹ️  未找到 {BLACKLIST_PATH}，本地黑名单层跳过")

    if GOOGLE_SAFE_BROWSING_KEY and not GOOGLE_SAFE_BROWSING_KEY.startswith("在此"):
        print("🔍 Google Safe Browsing 已配置")
    else:
        print("ℹ️  Google Safe Browsing 未配置，第3层检测将跳过")

    yield
    print("🛑 服务已关闭")


# FastAPI实例

app = FastAPI(title="网安卫士 AI 后端 API（多层检测版）", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# 主预测接口

@app.post("/predict")
async def predict(request: UrlRequest):
    url = request.url.strip()
    html_content = request.html
    domain = get_domain(url)

    # 第1层：本地黑名单快查
    if domain and domain in local_blacklist:
        print(f"🚫 [第1层] 本地黑名单命中: {domain}")
        return build_result(url, True, 1.0, "本地黑名单命中", "本地黑名单")

    # 第2层：白名单快速放行

    if any(w in url for w in WHITE_LIST):
        return build_result(url, False, 0.0, "官方白名单受信任网站", "白名单")

    # 第3层：Google Safe Browsing
    gsb_dangerous, gsb_reason = await check_google_safe_browsing(url)
    if gsb_dangerous:
        print(f"🔴 [第3层] Google SB 命中: {url}")
        return build_result(url, True, 1.0, gsb_reason, "Google Safe Browsing")

    # 第4层：ML 特征检测
    if model is None or feature_columns is None:
        raise HTTPException(
            status_code=500,
            detail="模型或特征列文件未加载，请先运行 train_realtime.py"
        )

    try:
        raw_features = extract_features(url, html_content)
        try:
            ordered_vector = [raw_features[col] for col in feature_columns]
        except KeyError as e:
            raise HTTPException(
                status_code=500,
                detail=(
                    f"特征对齐失败，缺失键: {e}。"
                    f"请确认 features.py 中的 UCI_COLUMN_ORDER 与 dataset.csv 表头一致。"
                )
            )

        phishing_prob = float(model.predict_proba([ordered_vector])[0][1])
        print(f"📊 [第4层] ML 概率: {phishing_prob:.2%} → {url}")

        # 高置信度直接拦截
        if phishing_prob > 0.80:
            return build_result(
                url, True, phishing_prob,
                "AI 深度特征分析：高风险钓鱼网站", "ML特征检测"
            )

        # 低风险直接放行
        if phishing_prob <= 0.35:
            return build_result(
                url, False, phishing_prob,
                "AI 检测：安全网站", "ML特征检测"
            )

        # 灰色地带（0.35 ~ 0.80）：进入深度检测
        print(f"🔍 [灰色地带] 进入深度检测: {url} (ML={phishing_prob:.2%})")

        # 第5+6层：视觉 OCR 审计+品牌仿冒检测
        ocr_text, final_html = await perform_visual_scan(url)

        # 第5层：品牌仿冒
        spoofed, spoof_reason = check_brand_spoofing(
            url, ocr_text, final_html or html_content or ""
        )
        if spoofed:
            print(f"🔴 [第5层] 品牌仿冒: {spoof_reason}")
            return build_result(url, True, 0.99, spoof_reason, "品牌仿冒检测")

        # 第6层：视觉不一致性
        incon_score, detected_words = check_visual_inconsistency(ocr_text, final_html)
        if incon_score >= 1:
            reason = f"视觉审计拦截：检测到图片伪装敏感词 {detected_words}"
            print(f"🔴 [第6层] 视觉不一致: {reason}")
            return build_result(
                url, True, 0.98, reason, "视觉OCR审计",
                visual_alert=True, detected_words=detected_words
            )

        # 所有层均通过
        reason = f"AI 疑似（{phishing_prob:.2%}），深度审计未发现异常，建议谨慎访问"
        return build_result(url, False, phishing_prob, reason, "深度审计通过")

    except HTTPException:
        raise
    except Exception as e:
        print(f"❌ 预测过程出错 [{url}]: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# 健康检查接口

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "model_loaded": model is not None,
        "feature_columns_loaded": feature_columns is not None,
        "feature_dim": len(feature_columns) if feature_columns else 0,
        "blacklist_size": len(local_blacklist),
        "google_sb_enabled": (
            bool(GOOGLE_SAFE_BROWSING_KEY) and
            not GOOGLE_SAFE_BROWSING_KEY.startswith("在此")
        ),
        "detection_layers": [
            "本地黑名单", "白名单", "Google Safe Browsing",
            "ML特征检测(XGBoost)", "品牌仿冒检测", "视觉OCR审计"
        ]
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)