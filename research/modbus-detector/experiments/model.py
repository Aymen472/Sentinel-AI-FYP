import numpy as np,pandas as pd,lightgbm as lgb,json,sys
from sklearn.metrics import roc_auc_score
W='/root/work/'
MB=['mb_req','mb_resp','mb_unanswered','mb_write_frac','mb_read_frac','mb_other_frac','mb_exc_frac','mb_badlen','mb_max_frames','mb_max_read_qty','mb_addr_ratio','mb_fc_n','mb_txid_ratio','is502']
FL=['Flow Duration','Total Fwd Packet','Total Bwd packets','Total Length of Fwd Packet','Total Length of Bwd Packet','Fwd Packet Length Max','Fwd Packet Length Mean','Fwd Packet Length Std','Bwd Packet Length Max','Bwd Packet Length Mean','Bwd Packet Length Std','Flow Bytes/s','Flow Packets/s','Flow IAT Mean','Flow IAT Std','Flow IAT Max','Flow IAT Min','Fwd IAT Mean','Fwd IAT Std','Fwd IAT Max','Bwd IAT Mean','Bwd IAT Std','Bwd IAT Max','FIN Flag Count','SYN Flag Count','RST Flag Count','PSH Flag Count','ACK Flag Count','Down/Up Ratio','Average Packet Size','Active Mean','Idle Mean']
def load():
    d=pd.read_parquet(W+'all.parquet');CT=[c for c in d.columns if c.startswith(('c60_','c1h_','r_'))]
    d[FL+MB+CT]=d[FL+MB+CT].replace([np.inf,-np.inf],np.nan).fillna(0).astype('float32');return d,CT
P=dict(objective='binary',learning_rate=.05,num_leaves=15,min_data_in_leaf=200,feature_fraction=.6,bagging_fraction=.7,bagging_freq=1,lambda_l2=5,max_bin=127,num_threads=4,verbosity=-1,seed=7,deterministic=True)
def weights(d):
    """each lab, and inside it each class, and inside attacks each family, gets equal total weight"""
    w=np.zeros(len(d));k=d.lab.astype(str)+'|'+d.y.astype(str)+'|'+d.family.astype(str);n=k.map(k.value_counts())
    nf=k.groupby([d.lab,d.y]).transform('nunique');w=1/n.values/nf.values;return w*len(d)/w.sum()
def fit(tr,cols,rounds=300): return lgb.train(P,lgb.Dataset(tr[cols],tr.y,weight=weights(tr)),rounds)
def thr(s,d,q=.99):
    """alert if score > t. t keeps false alerts at or below 1% in EVERY calibration lab"""
    b=(d.y==0).values;return max(np.quantile(s[b&(d.lab==l).values],q) for l in d.lab[b].unique())
