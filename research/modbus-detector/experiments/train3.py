import sys;sys.path.insert(0,'/root/scripts')
import train2 as T;from train2 import *
pd.set_option('display.width',250)
C=[x for x in COLS if x not in NOV];cal=(D.role=='cal').values;te=(D.role=='test').values
D['lab']=D.site.replace({'cic-ied':'cic','lem-12rtu':'lem','lem-3rtu':'lem','lem-6rtu':'lem'});sites=list(D.site.unique())
allow=X[NOV].max(axis=1).values>0
def site_thr(s,t0,l):
    m=cal&(D.site==l).values;return max(np.quantile(s[m],.99),.02) if m.sum()>=200 else t0
def table(preds,ss,mask):
    r=[]
    for l in ss:
        q=mask&(D.site==l).values
        for n,a in preds.items():
            p=q&y;r.append(dict(site=l,model=n,fpr=a[q&~y].mean(),fp=int(a[q&~y].sum()),nb=int((q&~y).sum()),recall=a[p].mean() if p.any() else np.nan,macro=pd.Series(a[p]).groupby(D.family.values[p]).mean().mean() if p.any() else np.nan,na=int(p.sum())))
    return pd.DataFrame(r)
if __name__=='__main__':
    # A) trained on two labs (cic, coi) only
    tr=(D.role=='train').values;va=(D.role=='val').values&~y
    m=fit(tr,C);s=m.predict(X[C]);t0=max(np.quantile(s[va&(D.site==l).values],.99) for l in('cic','cic-ied','coi'))
    ml=np.zeros(len(D),bool)
    for l in sites: q=(D.site==l).values;ml[q]=s[q]>site_thr(s,t0,l)
    P0={'v4 normal':v4>=V4,'allow':allow,'ML':ml,'allow+ML':allow|ml}
    vs=np.zeros(len(D),bool)
    for l in sites:
        q=(D.site==l).values;c=q&cal;vs[q]=v4[q]>(np.quantile(v4[c],.99) if c.any() else V4)
    P0={'v4 normal':v4>=V4,'v4 site thr':vs,**{k:P0[k] for k in('allow','ML','allow+ML')}}
    A=table(P0,sites,te);A.to_csv(W+'resA.csv',index=False)
    for k in('fpr','recall','macro'): print(k);print(A.pivot(index='site',columns='model',values=k).loc[sites,list(P0)].round(4).to_string())
    print(A[A.model=='allow+ML'][['site','fp','nb','na']].to_string())
    # B) leave one lab out: ML trained on all other labs
    ml2=np.zeros(len(D),bool);sc=np.zeros(len(D))
    for L in D.lab.unique():
        o=(D.lab!=L).values&(D.role!='cal').values;m=fit(o,C);sc_=m.predict(X[C]);t0=max(np.quantile(sc_[cal&(D.site==l).values],.99) for l in D.site[D.lab!=L].unique())
        for l in D.site[D.lab==L].unique(): q=(D.site==l).values;ml2[q]=sc_[q]>site_thr(sc_,min(t0,.5),l);sc[q]=sc_[q]
    np.save(W+'lolo_score.npy',sc);np.save(W+'lolo_pred.npy',ml2)
    B=table({'ML LOLO':ml2,'allow+ML LOLO':allow|ml2},sites,te);B.to_csv(W+'resB.csv',index=False);print(B.round(4).to_string())
    q=te&y;x=pd.DataFrame(dict(f=(D.site+':'+D.family)[q].values,**{k:v[q] for k,v in P0.items()},LOLO=ml2[q]));g=x.groupby('f').mean().round(3);g['n']=x.groupby('f').size();g.to_csv(W+'fam.csv');print(g.to_string())
