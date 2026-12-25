import sys;sys.path.insert(0,'/root/scripts')
from train3 import *
import json,hashlib
def proto(d,blim): # Modbus/TCP format broken, several PDUs packed in one segment, or more answers than questions, beyond what the site normally shows
    return ((d['raw|mb_badlen']>blim['bad'])|(d['raw|mb_max_frames']>blim['frm'])|(-d['raw|mb_unanswered']>blim['extra'])).values
def limits(x): return dict(bad=float(x['raw|mb_badlen'].max()),frm=max(1.,float(x['raw|mb_max_frames'].max())),extra=max(0.,float((-x['raw|mb_unanswered']).max())))
if __name__=='__main__':
    tr=(D.role=='train').values;va=(D.role=='val').values&~y
    m=fit(tr,C);s=m.predict(X[C]);t0=float(max(np.quantile(s[va&(D.site==l).values],.99) for l in('cic','cic-ied','coi')))
    m.save_model(W+'modbus_ml.txt');json.dump(dict(features=C,global_threshold=t0,site_quantile=.99,min_site_threshold=.02,min_calibration_flows=200),open(W+'modbus_ml.json','w'))
    print('sha256',hashlib.sha256(open(W+'modbus_ml.txt','rb').read()).hexdigest(),'t0',t0)
    ml=np.zeros(len(D),bool);pr=np.zeros(len(D),bool)
    for l in sites: q=(D.site==l).values;ml[q]=s[q]>site_thr(s,t0,l);pr[q]=proto(X[q],limits(X[q&cal]))
    P0={'allow':allow,'proto':pr,'ML':ml,'allow+proto':allow|pr,'all three':allow|pr|ml}
    A=table(P0,sites,te);A.to_csv(W+'resF.csv',index=False)
    for k in('fpr','recall','macro'): print(k);print(A.pivot(index='site',columns='model',values=k).loc[sites,list(P0)].round(4).to_string())
    q=te&y;x=pd.DataFrame(dict(f=(D.site+':'+D.family)[q].values,**{k:v[q] for k,v in P0.items()}));g=x.groupby('f').mean().round(3);print(g[g['proto']>0].to_string())
