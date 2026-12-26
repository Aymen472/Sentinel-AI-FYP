"""What is normal at THIS site: learned only from an attack-free learning period, no labels needed."""
import numpy as np,pandas as pd
MB=['mb_req','mb_resp','mb_unanswered','mb_write_frac','mb_read_frac','mb_other_frac','mb_exc_frac','mb_badlen','mb_max_frames','mb_max_read_qty','mb_addr_ratio','mb_fc_n','mb_txid_ratio']
FL=['Flow Duration','Total Fwd Packet','Total Bwd packets','Fwd Packet Length Max','Fwd Packet Length Mean','Bwd Packet Length Max','Bwd Packet Length Mean','Flow Packets/s','Flow IAT Mean','Flow IAT Std','Flow IAT Max','SYN Flag Count','RST Flag Count','FIN Flag Count']
CX=['c60_req','c60_wr','c60_oth','c60_syn','c60_rst_in','c60_exc_in','c60_bad','c60_stack','c60_hosts','c60_ports','c60_addrs','c60_wr_frac','r_req','r_wr','r_syn']
RAW=['mb_unanswered','mb_write_frac','mb_read_frac','mb_other_frac','mb_exc_frac','mb_badlen','mb_max_frames','mb_txid_ratio','c60_rst_in','c60_exc_in','c60_bad','c60_stack','c60_wr_frac','r_req','r_wr','r_syn','is502']
NOV=['nov_client','nov_pair','nov_service','nov_fc','nov_addr']
NUM=MB+FL+CX
COLS=[f'{p}|{c}' for c in NUM for p in('rank','over')]+['raw|'+c for c in RAW]+NOV
def _pair(a,b): return pd.Series(np.minimum(a,b).astype('i8').astype(str))+'-'+np.maximum(a,b).astype('i8').astype(str)
def _k(*c): return pd.util.hash_array(np.array(['|'.join(t) for t in zip(*[np.asarray(x).astype(str) for x in c])],dtype=object)) if len(c[0]) else np.array([],'u8')
def _num(d,c): return d[c].replace([np.inf,-np.inf],np.nan).fillna(0).to_numpy('f8')
class SiteBaseline:
    def fit(s,d,req):
        d=d.reset_index(drop=True);s.hosts=np.unique(np.concatenate([d.cl,d.ot]));s.pairs=set(_pair(d.cl.values,d.ot.values));s.svc=set(_pair(d.cl.values,d.ot.values)+':'+np.minimum(d['Src Port'],d['Dst Port']).astype(str).values)
        s.fc=np.unique(_k(req.cl,req.sv,req.fc));s.ad=np.unique(_k(req.sv,req.fc,req.addr))
        s.q={}
        for st in(0,1):
            x=d[d.is502==st]
            if len(x)<20: x=d
            for c in NUM: s.q[st,c]=np.sort(_num(x,c))
        return s
    def transform(s,d,req):
        """req: rows (i=position in d, cl, sv, fc, addr) of the Modbus requests inside each flow"""
        n=len(d);o={}
        for c in NUM:
            v=_num(d,c);r=np.zeros(n,'f4');ov=np.zeros(n,'f4')
            for st in(0,1):
                m=(d.is502==st).values;q=s.q[st,c];w=v[m]
                r[m]=(np.searchsorted(q,w,'left')+np.searchsorted(q,w,'right'))/2/len(q)
                hi=q[min(len(q)-1,int(.999*len(q)))];lo=q[int(.001*len(q))];e=1e-3+abs(np.median(q))*.05
                ov[m]=np.clip(np.sign(w-hi)*np.log1p(np.maximum(w-hi,0)/(abs(hi)+e))-np.log1p(np.maximum(lo-w,0)/(abs(lo)+e)),-8,8)
            o[f'rank|{c}']=r;o[f'over|{c}']=ov
        for c in RAW: o['raw|'+c]=_num(d,c).astype('f4')
        pr=_pair(d.cl.values,d.ot.values)
        o['nov_client']=(~np.isin(d.cl.values,s.hosts)).astype('f4');o['nov_pair']=(~pr.isin(s.pairs)).values.astype('f4')
        o['nov_service']=(~(pr+':'+np.minimum(d['Src Port'],d['Dst Port']).astype(str).values).isin(s.svc)).values.astype('f4')
        for nm,k,b in(('nov_fc',_k(req.cl,req.sv,req.fc),s.fc),('nov_addr',_k(req.sv,req.fc,req.addr),s.ad)):
            z=np.zeros(n,'f4');u=~np.isin(k,b);t=np.bincount(req.i,minlength=n);h=np.bincount(req.i[u],minlength=n);z=(h/np.maximum(t,1)).astype('f4');o[nm]=z
        return pd.DataFrame(o)[COLS]
