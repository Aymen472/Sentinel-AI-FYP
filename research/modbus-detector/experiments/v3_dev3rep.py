import sys;sys.path.insert(0,'/root/scripts')
import pandas as pd,numpy as np
from site_monitor import *
W='/root/work/';T=pd.read_parquet(W+'v3_truth.parquet');A=pd.read_parquet(W+'v3_alerts.parquet');pd.set_option('display.width',260)
def rep(T,A,C=CHECKS):
    P=A.assign(v=1).pivot_table(index=['site','g','w'],columns='check',values='v',aggfunc='max',fill_value=0).reindex(columns=C,fill_value=0).reset_index()
    X=T.merge(P,on=['site','g','w'],how='left').fillna({c:0 for c in C});X['ANY']=X[ALERTS].max(axis=1);X['ANY+ML']=X[C].max(axis=1);b=X[X.fam==''];a=X[X.fam!='']
    r=b.groupby('site')[C+['ANY','ANY+ML']].mean().mul(100).round(2);r.insert(0,'win',b.groupby('site').size());print('FALSE % of normal windows');print(r.rename(columns=lambda c:c[:11]).to_string())
    r=a.groupby(['site','fam'])[C+['ANY','ANY+ML']].mean().mul(100).round(0);r.insert(0,'win',a.groupby(['site','fam']).size());print('CAUGHT %');print(r.rename(columns=lambda c:c[:11]).to_string())
    A=A[A.check!='ml_site'];n=X[X.fam==''][['site','g','w']];f=A.merge(n);h=b.groupby('site').size()*WINDOW/3600;o=[]
    for (s,g),x in f.groupby(['site','g']): o.append(incidents(x).assign(site=s))
    I=pd.concat(o);print('FALSE incidents');t=I.groupby(['site','check']).size().unstack(fill_value=0);t['hours']=h.round(1);t['per_day']=(t.drop(columns='hours').sum(axis=1)/h*24).round(1);print(t.to_string())
if __name__=='__main__': rep(T,A)
