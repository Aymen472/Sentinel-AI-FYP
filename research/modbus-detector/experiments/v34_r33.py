import pickle,sys,numpy as np,pandas as pd
R=pickle.load(open('/root/work/ev33.pkl','rb'));ip=lambda x:'.'.join(str((int(x)>>s)&255) for s in(24,16,8,0))
LOGIN={21,22,23,3389,5900,5985,5986};FILE={135,139,445}
def spread(d,n,hold=3600):
    """windows in which a sender has reached n new targets within the last hour"""
    out=[]
    for s,g in d.groupby('src'):
        g=g.sort_values('ts');k=g.dst.astype(str)+':'+g.dp.astype(str);t=g.ts.values;w=g.w.values;last={};
        from collections import OrderedDict
        q=OrderedDict()
        for a,b,c in zip(k,t,w):
            q.pop(a,None);q[a]=b
            while q and next(iter(q.values()))<b-hold: q.popitem(last=False)
            if len(q)>=n: out.append((c,s))
    return pd.DataFrame(sorted(set(out)),columns=['w','s'])
def rules(d,kn=20,un=6):
    r={}
    fl=d[d.new].groupby('w').src.nunique();cal=~(d.new&d.w.isin(fl.index[fl>20]));d=d[cal]
    r['scan_known']=spread(d[~d.new],kn);r['scan_unknown']=spread(d[d.new],un)
    x=d[d.new&(d.proto==6)&d.dp.isin(LOGIN|FILE)];r['login_unknown']=x[['w','src']].drop_duplicates().rename(columns=dict(src='s'))
    x=d[~d.new&(d.proto==6)&d.dp.isin(LOGIN)];r['login_known']=x[['w','src']].drop_duplicates().rename(columns=dict(src='s'))
    t=d[d.proto==6];a=t[t.new].groupby(['src','dst']).ts.min();b=t[t.newd]
    j=[(s2,d2) for s2,d2 in zip(b.dst,b.src)];f=a.reindex(pd.MultiIndex.from_tuples(j)).values if len(j) else np.array([]);x=b[(f<b.ts.values)] if len(j) else b;r['callback']=x[['w','src']].drop_duplicates().rename(columns=dict(src='s'))
    return r
if __name__=='__main__':
    tot={}
    for s,g,d,at,no in R:
        if len(d)>400000: d=d.drop_duplicates(['w','src','dst','dp'])
        r=rules(d) if len(d) else {};T=tot.setdefault(s,[0,0,{},{}]);T[0]+=len(at);T[1]+=len(no);A=set();N=set()
        for k,x in r.items():
            a=set(x.w)&at;n=set(x.w)&no;A|=a;N|=n
            T[2][k]=T[2].get(k,0)+len(a);T[3][k]=T[3].get(k,0)+len(n)
            if n and s!='scan': print('  normal',s,g[:22],k,len(n),[(ip(i),int(c)) for i,c in x[x.w.isin(no)].s.value_counts().head(3).items()],d[(d.src==x[x.w.isin(no)].s.iloc[0])].dp.value_counts().head(5).to_dict())
        T[2]['ANY']=T[2].get('ANY',0)+len(A);T[3]['ANY']=T[3].get('ANY',0)+len(N)
        if s=='tu': print(g,len(at),len(no),'any att',len(A),'norm',len(N),{k:len(set(x.w)&at) for k,x in r.items()})
    for s,t in tot.items(): print(s,'att',t[0],{k:v for k,v in t[2].items() if v},'| norm',t[1],{k:v for k,v in t[3].items() if v})
