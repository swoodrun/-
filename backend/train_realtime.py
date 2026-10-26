"""
train_realtime.py（重构版）
===========================
改动说明：
  1. 改用高质量 UCI 数据集（dataset.csv，~11000条）替代实时爬取
  2. 新增 feature_columns.joblib，锁定训练时的列顺序，防止推理端特征偏移
  3. 修正 scale_pos_weight：UCI 数据集相对平衡，设为 1
  4. 加入 classification_report + AUC 评估，让你知道模型到底多准
  5. 如果没有 dataset.csv，自动降级为实时爬取模式（保留兼容性）

使用方式：
  1. 下载 UCI Phishing Websites 数据集：
     https://archive.ics.uci.edu/dataset/327/phishing+websites
     解压后将 dataset.csv 放到本脚本同目录
  2. 运行：python train_realtime.py
  3. 会生成 phishing_model.joblib 和 feature_columns.joblib 两个文件
"""

import os
import io
import joblib
import concurrent.futures

import pandas as pd
import requests
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score

from features import extract_features

# 配置
DATASET_CSV = "dataset.csv"           # UCI 数据集路径
PHISHTANK_URL = "http://data.phishtank.com/data/online-valid.csv"
SAFE_URLS_FILE = "safe_urls.txt"
MODEL_OUTPUT = "phishing_model.joblib"
COLUMNS_OUTPUT = "feature_columns.joblib"


# 模式 A：UCI 数据集训练

def train_from_uci():
    """
    直接使用 UCI 已标注数据集训练，特征已对齐，质量最高。
    UCI 标签：Result = -1（合法）或 1（钓鱼）
    """
    print(f"📂 正在加载 UCI 数据集: {DATASET_CSV}")
    df = pd.read_csv(DATASET_CSV)

    # 排除非特征列
    drop_cols = [c for c in ['index', 'Result'] if c in df.columns]
    X = df.drop(columns=drop_cols)
    y = df['Result'].map({-1: 0, 1: 1})  # -1→0(安全)，1→1(钓鱼)

    print(f"✅ 数据加载完成：共 {len(df)} 条，特征维度 {X.shape[1]}")
    print(f"   钓鱼样本: {y.sum()} 条 | 安全样本: {(y==0).sum()} 条")

    # 锁定并保存训练时的列顺序（推理端必须与此保持一致）
    feature_columns = list(X.columns)
    joblib.dump(feature_columns, COLUMNS_OUTPUT)
    print(f"🔒 特征顺序已锁定并保存至 {COLUMNS_OUTPUT}（{len(feature_columns)} 维）")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    # scale_pos_weight=1：UCI 数据集 6:4 接近平衡，无需补偿
    model = XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        scale_pos_weight=1,
        eval_metric='auc',
        use_label_encoder=False,
        random_state=42
    )

    print("🚀 正在训练 XGBoost 模型（UCI 模式）...")
    model.fit(X_train, y_train)

    # 评估
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 45)
    print("         模型评估报告（测试集 20%）")
    print("=" * 45)
    print(classification_report(y_test, y_pred, target_names=['安全', '钓鱼']))
    auc = roc_auc_score(y_test, y_prob)
    print(f"AUC 得分: {auc:.4f}")
    print("=" * 45)

    if auc >= 0.92:
        print("🎉 AUC ≥ 0.92，达到工业级水准！")
    elif auc >= 0.85:
        print("✅ AUC ≥ 0.85，准确率良好。")
    else:
        print("⚠️  AUC 低于 0.85，建议检查特征列名是否与 dataset.csv 完全对齐。")

    joblib.dump(model, MODEL_OUTPUT)
    print(f"\n💾 模型已保存至 {MODEL_OUTPUT}")
    return model, feature_columns


# 模式 B：实时爬取训练

def get_phish_urls(limit=500):
    print("🌐 正在从 PhishTank 获取最新钓鱼链接...")
    headers = {'User-Agent': 'phishtank/competition_project'}
    try:
        res = requests.get(PHISHTANK_URL, headers=headers, timeout=30)
        df = pd.read_csv(io.StringIO(res.text))
        return df['url'].head(limit).tolist()
    except Exception as e:
        print(f"❌ 获取 PhishTank 数据失败: {e}")
        return []


def get_safe_urls(limit=500):
    """
    优先从本地文件读取安全 URL，其次从 Tranco 榜单获取真实域名。
    保证与钓鱼样本数量相当（1:1），避免严重不平衡。
    """
    if os.path.exists(SAFE_URLS_FILE):
        with open(SAFE_URLS_FILE, 'r', encoding='utf-8') as f:
            urls = [line.strip() for line in f if line.strip()]
        if len(urls) >= limit:
            print(f"📄 从本地文件加载 {limit} 条安全 URL")
            return urls[:limit]

    # 从 Tranco 获取 Top 域名
    print("🌐 正在从 Tranco 获取安全域名...")
    try:
        res = requests.get(
            "https://tranco-list.eu/download/X5GGG/1000000", timeout=30
        )
        lines = res.text.strip().split('\n')
        domains = [
            f"https://{line.split(',')[1]}"
            for line in lines[1:limit + 1]
            if ',' in line
        ]
        print(f"✅ 获取到 {len(domains)} 条 Tranco 安全域名")
        return domains
    except Exception as e:
        print(f"❌ Tranco 获取失败: {e}，使用内置备用列表")
        return [
            "https://www.google.com", "https://www.wikipedia.org",
            "https://www.amazon.com", "https://www.microsoft.com",
            "https://www.apple.com", "https://www.github.com",
        ]


def wrapper_extract(url, label):
    """
    训练时必须获取 HTML，保证与推理端特征提取逻辑完全一致。
    网络请求失败时传 None，extract_features 会用 0 填充 HTML 特征。
    """
    html = None
    try:
        headers = {
            'User-Agent': (
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                'AppleWebKit/537.36 (KHTML, like Gecko) '
                'Chrome/120.0.0.0 Safari/537.36'
            )
        }
        r = requests.get(url, timeout=8, headers=headers, allow_redirects=True)
        if r.status_code == 200:
            html = r.text
    except Exception:
        pass

    feat = extract_features(url, html)
    vector = list(feat.values())
    vector.append(label)
    return vector


def train_from_realtime():
    """
    实时爬取模式：从 PhishTank + Tranco 各取约 500 条，
    训练时同步抓取 HTML，保证特征一致性。
    """
    phish_urls = get_phish_urls(limit=500)
    safe_urls = get_safe_urls(limit=len(phish_urls))  # 保持 1:1 平衡

    all_tasks = (
        [(url, 1) for url in phish_urls] +
        [(url, 0) for url in safe_urls]
    )

    print(f"⏳ 开始并行采集特征（共 {len(all_tasks)} 条，含 HTML 抓取，需要几分钟）...")
    dataset = []
    # max_workers=10 防止过快被封 IP
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(wrapper_extract, u, l) for u, l in all_tasks]
        done = 0
        for future in concurrent.futures.as_completed(futures):
            try:
                dataset.append(future.result())
            except Exception:
                pass
            done += 1
            if done % 50 == 0:
                print(f"   已完成 {done}/{len(all_tasks)}")

    df = pd.DataFrame(dataset)
    X = df.iloc[:, :-1]
    y = df.iloc[:, -1]

    feature_columns = list(X.columns)
    joblib.dump(feature_columns, COLUMNS_OUTPUT)
    print(f"🔒 特征顺序已保存至 {COLUMNS_OUTPUT}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42
    )

    neg = (y_train == 0).sum()
    pos = (y_train == 1).sum()
    weight = neg / pos if pos > 0 else 1.0

    model = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.05,
        scale_pos_weight=weight,
        eval_metric='auc',
        use_label_encoder=False,
        random_state=42
    )

    print("🚀 正在训练 XGBoost 模型（实时模式）...")
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n" + "=" * 45)
    print("         模型评估报告")
    print("=" * 45)
    print(classification_report(y_test, y_pred, target_names=['安全', '钓鱼']))
    print(f"AUC 得分: {roc_auc_score(y_test, y_prob):.4f}")
    print("=" * 45)

    joblib.dump(model, MODEL_OUTPUT)
    print(f"\n💾 模型已保存至 {MODEL_OUTPUT}")
    return model, feature_columns


# 入口

def run_train():
    if os.path.exists(DATASET_CSV):
        print("🎯 检测到 dataset.csv，使用 UCI 高质量数据集模式（推荐）")
        train_from_uci()
    else:
        print(
            "⚠️  未找到 dataset.csv，降级为实时爬取模式。\n"
            "   建议从以下地址下载 UCI 数据集以获得更高准确率：\n"
            "   https://archive.ics.uci.edu/dataset/327/phishing+websites"
        )
        train_from_realtime()


if __name__ == "__main__":
    run_train()
