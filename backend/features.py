import re
import warnings
from datetime import datetime
from urllib.parse import urlparse

from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning

warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

# 可选依赖（缺失时自动降级为占位符，不影响运行）
try:
    import whois as _whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import dns.resolver as _dns_resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

# 视觉敏感词库
SENSITIVE_VOCAB = [
    '登录', '帐号', '账号', '密码', '验证码', '安全中心', '实名认证',
    'QQ', '微信', '支付', 'login', 'password', 'verify', '银行卡号', '银行'
]

# 辅助函数

def check_visual_inconsistency(ocr_text, html_content):
    """
    计算视觉不一致性得分。
    逻辑：OCR 在图片中检测到敏感词，但 HTML 源码中没有，则风险极高。
    """
    if not ocr_text:
        return 0, []
    ocr_hits  = [w for w in SENSITIVE_VOCAB if w.lower() in ocr_text.lower()]
    html_hits = [w for w in SENSITIVE_VOCAB if w.lower() in (html_content or "").lower()]
    missing   = list(set(ocr_hits) - set(html_hits))
    return len(missing), missing


def _get_whois_features(domain: str) -> dict:
    """
    通过 WHOIS 查询域名注册时长和年龄。
    UCI 标注：
      Domain_registeration_length：注册期限 ≤1年 → 1(钓鱼)，>1年 → -1(合法)
      age_of_domain               ：域名年龄 ≤1年 → 1(钓鱼)，>1年 → -1(合法)
    查询失败或库未安装时返回 0（中性占位）。
    """
    default = {'Domain_registeration_length': 0, 'age_of_domain': 0}
    if not WHOIS_AVAILABLE:
        return default
    try:
        w = _whois.whois(domain)

        # 域名年龄
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created and isinstance(created, datetime):
            age_days = (datetime.now() - created).days
            # 钓鱼网站通常注册不足180天
            age_val = -1 if age_days > 365 else (0 if age_days > 180 else 1)
        else:
            age_val = 0

        # 注册有效期
        expires = w.expiration_date
        if isinstance(expires, list):
            expires = expires[0]
        if expires and isinstance(expires, datetime):
            reg_days = (expires - datetime.now()).days
            # 只续费一年通常是钓鱼网站的行为
            reg_val = -1 if reg_days > 365 else (0 if reg_days > 0 else 1)
        else:
            reg_val = 0

        return {
            'Domain_registeration_length': reg_val,
            'age_of_domain': age_val
        }
    except Exception:
        return default


def _get_dns_feature(domain: str) -> int:
    """
    检查域名是否有有效的记录。
    UCI 标注：有记录→-1(合法)，无记录→1(钓鱼)
    查询失败或库未安装时返回-1（保守策略：不误判正常网站）。
    """
    if not DNS_AVAILABLE:
        return -1
    try:
        _dns_resolver.resolve(domain, 'A', lifetime=3)
        return -1  # 有 DNS记录 →合法
    except (_dns_resolver.NXDOMAIN, _dns_resolver.NoAnswer):
        return 1   # 无记录→可疑
    except Exception:
        return -1  # 超时等其他错误→保守返回合法

# 主特征提取函数

def extract_features(url, html_content=None):
    """
    提取 30 个维度的特征，Key严格与UCI dataset.csv列名对齐。
    UCI 标注规范：-1 = 合法, 0 = 疑似/未知, 1 = 钓鱼
    """
    if not url.startswith('http'):
        url = 'http://' + url

    parsed_url = urlparse(url)
    domain     = parsed_url.netloc
    f          = {}

    # 1. URL 静态特征
    ip_pattern = r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])"
    f['having_IP_Address'] = 1 if re.search(ip_pattern, domain) else -1

    url_len = len(url)
    f['URL_Length'] = 1 if url_len > 75 else (0 if url_len >= 54 else -1)

    short_pattern = r'bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|is\.gd|cli\.gs'
    f['Shortining_Service'] = 1 if re.search(short_pattern, url) else -1

    f['having_At_Symbol']        = 1 if "@" in url else -1
    f['double_slash_redirecting'] = 1 if url.rfind('//') > 7 else -1
    f['Prefix_Suffix']           = 1 if '-' in domain else -1

    # 去掉 www. 后计算子域数量
    clean_domain = re.sub(r'^www\.', '', domain)
    dots = clean_domain.count('.')
    f['having_Sub_Domain'] = -1 if dots == 1 else (0 if dots == 2 else 1)

    f['SSLfinal_State'] = -1 if url.startswith('https') else 1

    # 2. WHOIS特征
    whois_feats = _get_whois_features(domain)
    f['Domain_registeration_length'] = whois_feats['Domain_registeration_length']
    f['age_of_domain']               = whois_feats['age_of_domain']

    # 3. DNS特征
    f['DNSRecord'] = _get_dns_feature(domain)

    # 4. HTML 内容特征
    if html_content:
        try:
            soup = BeautifulSoup(html_content, 'html.parser')

            # URL_of_Anchor：站外链接占比
            anchors = soup.find_all('a', href=True)
            unsafe  = 0
            for a in anchors:
                href = a['href'].lower().strip()
                if href.startswith('#') or href.startswith('javascript'):
                    continue
                a_domain = urlparse(href).netloc
                if a_domain and a_domain != domain:
                    unsafe += 1
            rate = unsafe / len(anchors) if anchors else 0
            f['URL_of_Anchor'] = 1 if rate > 0.67 else (0 if rate >= 0.31 else -1)

            # SFH：表单提交目标
            forms   = soup.find_all('form', action=True)
            sfh_val = -1
            for form in forms:
                action = form['action'].strip().lower()
                if action in ["", "about:blank"]:
                    sfh_val = 1
                    break
                elif action.startswith('http') and urlparse(action).netloc != domain:
                    sfh_val = 0
            f['SFH'] = sfh_val

            f['Iframe']              = 1 if soup.find('iframe') else -1
            f['Submitting_to_email'] = 1 if "mailto:"        in html_content else -1
            f['on_mouseover']        = 1 if "onmouseover"    in html_content else -1
            f['RightClick']          = 1 if "event.button==2" in html_content else -1
            f['popUpWidnow']         = 1 if "window.open"    in html_content else -1

            # Request_URL：外部图片资源占比
            imgs     = soup.find_all('img', src=True)
            ext_imgs = [i for i in imgs if domain not in i['src'] and i['src'].startswith('http')]
            f['Request_URL'] = 1 if (len(imgs) > 0 and len(ext_imgs) / len(imgs) > 0.6) else -1

            # Links_in_tags：script/link 外部资源占比
            tags = soup.find_all(['script', 'link'], src=True)
            f['Links_in_tags'] = 1 if (
                len(tags) > 0 and
                sum(1 for t in tags if domain not in str(t)) / len(tags) > 0.81
            ) else -1

        except Exception:
            for k in ['URL_of_Anchor', 'SFH', 'Iframe', 'Submitting_to_email',
                      'on_mouseover', 'RightClick', 'popUpWidnow',
                      'Request_URL', 'Links_in_tags']:
                f[k] = 0
    else:
        for k in ['URL_of_Anchor', 'SFH', 'Iframe', 'Submitting_to_email',
                  'on_mouseover', 'RightClick', 'popUpWidnow',
                  'Request_URL', 'Links_in_tags']:
            f[k] = 0

    # 5. 其余占位符（无法实时获取的特征）
    placeholders = {
        'Favicon':               -1,  # 假设 favicon 正常
        'port':                  -1,  # 假设端口正常
        'HTTPS_token':           -1,  # 假设域名中无 https 字样混淆
        'Abnormal_URL':          -1,  # 假设 URL 无异常
        'Redirect':               0,  # 未知跳转次数
        'web_traffic':            0,  # 未知流量
        'Page_Rank':              0,  # 未知 PageRank
        'Google_Index':           0,  # 未知是否被收录
        'Links_pointing_to_page': 0,  # 未知外链数
        'Statistical_report':    -1,  # 假设未在黑名单
    }
    for k, v in placeholders.items():
        if k not in f:
            f[k] = v

    # 6. 严格按照 UCI 原始列顺序输出
    UCI_COLUMN_ORDER = [
        'having_IP_Address', 'URL_Length', 'Shortining_Service',
        'having_At_Symbol', 'double_slash_redirecting', 'Prefix_Suffix',
        'having_Sub_Domain', 'SSLfinal_State', 'Domain_registeration_length',
        'Favicon', 'port', 'HTTPS_token', 'Request_URL', 'URL_of_Anchor',
        'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
        'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe',
        'age_of_domain', 'DNSRecord', 'web_traffic', 'Page_Rank',
        'Google_Index', 'Links_pointing_to_page', 'Statistical_report'
    ]

    return {col: f.get(col, 0) for col in UCI_COLUMN_ORDER}