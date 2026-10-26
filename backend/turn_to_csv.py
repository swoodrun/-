# convert_arff_to_csv.py
from scipy.io import arff
import pandas as pd

# 读取 arff 文件
data, meta = arff.loadarff('Training Dataset.arff')
df = pd.DataFrame(data)

# arff 读出来的字符串是 bytes 类型，需要解码
for col in df.columns:
    if df[col].dtype == object:
        df[col] = df[col].str.decode('utf-8')

# Result 列转为数字
df['Result'] = df['Result'].astype(int)

df.to_csv('dataset.csv', index=True, index_label='index')
print(f"✅ 转换完成，共 {len(df)} 条，已保存为 dataset.csv")
print(f"列名：{list(df.columns)}")