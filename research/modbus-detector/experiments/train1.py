import sys;sys.path.insert(0,'/root/scripts')
from model import *
d,CT=load();v4=np.load(W+'v4.npy');tr=d.split=='train';va=(d.split=='val').values
sets={'flow_only':FL,'flow+modbus':FL+MB,'modbus_model':FL+MB+CT};S={'v4':v4};T={'v4 normal thr':0.02011871886248357}
for n,c in sets.items():
    m=fit(d[tr],c);S[n]=m.predict(d[c]);m.save_model(W+n.replace('+','_')+'.txt')
    if n=='modbus_model': imp=pd.Series(m.feature_importance('gain'),c).sort_values(ascending=False);print((imp/imp.sum()).head(18).round(3).to_string())
np.savez(W+'scores.npz',**S)
b=d.y.values==0;rows=[]
for n,s in S.items():
    t=thr(s[va],d[va])
    for nm,tt in ([('v4 normal thr',T['v4 normal thr'])] if n=='v4' else [])+[(n+' @1%val',t)]:
        for sp in['val','test_same','test_new']:
            for l in d.lab[d.split==sp].unique():
                q=((d.split==sp)&(d.lab==l)).values;a=s>=tt if 'normal' in nm else s>tt;att=q&~b
                fr=pd.Series(a[att]).groupby(d.family[att].values).mean()
                rows.append(dict(model=nm,split=sp,lab=l,fpr=a[q&b].mean(),nb=(q&b).sum(),recall=a[att].mean() if att.any() else np.nan,macro=fr.mean() if att.any() else np.nan,na=att.sum(),auc=roc_auc_score(~b[q],s[q]) if att.any() else np.nan))
r=pd.DataFrame(rows);r.to_csv(W+'res1.csv',index=False);print(r[r.split!='val'].round(4).to_string())
for sp in['test_same','test_new']:
    q=((d.split==sp)).values&~b;x=pd.DataFrame({n:(s>thr(s[va],d[va]))[q] for n,s in S.items()});x['f']=(d.lab+':'+d.family)[q].values
    g=x.groupby('f').mean().round(3);g['n']=x.groupby('f').size();print(g.to_string())
