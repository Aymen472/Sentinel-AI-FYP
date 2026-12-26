import sys;sys.path.insert(0,'/root/scripts')
from model import P,lgb,np,pd,roc_auc_score
from site_baseline import COLS,NOV
W='/root/work/';D=pd.read_parquet(W+'all2.parquet',columns=['y','family','group','role','site','t','is502','cl','ot','mb_req']);X=pd.read_parquet(W+'all2_x.parquet').astype('float32');v4=np.load(W+'v4all2.npy')
D['lab']=D.site.replace({'lem-other':'lem'});y=D.y.values==1;V4=0.02011871886248357
def weights(d):
    k=d.site+'|'+d.y.astype(str)+'|'+d.family;n=k.map(k.value_counts());nf=k.groupby([d.site,d.y]).transform('nunique');w=1/n.values/nf.values;return w*len(d)/w.sum()
def fit(m,cols,r=250): return lgb.train(P,lgb.Dataset(X.loc[m,cols],D.y[m],weight=weights(D[m])),r)
def ev(name,s,t,sites,at=None):
    out=[]
    for l in sites:
        q=((D.site==l)&(D.role=='test')).values;tt=at[l] if at else t;a=s>tt;p=q&y;fr=pd.Series(a[p]).groupby(D.family.values[p]).mean()
        out.append(dict(model=name,site=l,thr=round(float(tt),4),fpr=a[q&~y].mean(),nb=(q&~y).sum(),recall=a[p].mean() if p.any() else np.nan,macro=fr.mean() if p.any() else np.nan,na=p.sum(),auc=roc_auc_score(y[q],s[q]) if p.any() else np.nan))
    return out
q99=lambda s,m,q=.99:np.quantile(s[m],q)
if __name__=='__main__':
    new=['aeg','c4ot','icsflow','lem','lem-other','zero'];old=['cic','cic-ied','coi'];allow=X[NOV].max(1).values
    tr=(D.role=='train').values;va=(D.role=='val').values&~y;cal=(D.role=='cal').values;R=[]
    R+=ev('v4 normal',v4+1e-12,V4,old+new);R+=ev('allowlist rule',allow,0,old+new)
    for n,c in{'gbm no-novelty':[x for x in COLS if x not in NOV],'gbm full':COLS}.items():
        m=fit(tr,c);s=m.predict(X[c]);t=max(q99(s,va&(D.site==l).values) for l in old);R+=ev(n+' global',s,t,old+new)
        R+=ev(n+' site',s,t,old+new,{l:(max(q99(s,cal&(D.site==l).values),.02) if (cal&(D.site==l).values).sum()>=200 else t) for l in old+new})
        if n=='gbm full': S=s;t0=t;imp=pd.Series(m.feature_importance('gain'),c).sort_values(ascending=False);print((imp/imp.sum()).head(15).round(3).to_dict())
    r=pd.DataFrame(R);r.to_csv(W+'res2.csv',index=False);print(r.round(4).to_string())
    q=(D.role=='test').values&y;x=pd.DataFrame(dict(f=(D.site+':'+D.family)[q].values,v4=(v4>=V4)[q],allow=(allow>0)[q],full=(S>t0)[q]));g=x.groupby('f').mean().round(3);g['n']=x.groupby('f').size();print(g.to_string())
