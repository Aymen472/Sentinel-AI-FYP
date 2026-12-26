// Capture (pcap or pcapng) on stdin -> packet records on stdout and register-value changes in argv[1].
// Reads IPv4 and ARP headers and Modbus/TCP on port 502. Requests and answers are matched by connection and transaction id.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#pragma pack(1)
typedef struct{double ts;uint32_t src,dst;uint64_t smac;uint16_t sp,dp;uint8_t proto,flags,ttl,nfr,fc,exc,badlen,unit;uint16_t plen,txid,addr,qty;float lat;uint32_t n;}R; // 56
typedef struct{double ts;uint32_t cl,sv;uint8_t unit,fc;uint16_t addr,prev,val;uint8_t first;}V; // 25
typedef struct{uint64_t k;double ts;uint16_t addr,qty;uint8_t fc,unit,done;}Q;
typedef struct{uint64_t k;uint16_t v;}L;
#define QN (1u<<20)
#define LN (1u<<20)
static int thin=0;static uint64_t seen[QN];static Q*qt;static L*lt;static FILE*vf;static int link_;static uint32_t N=0;
static uint16_t b2(const uint8_t*p){return p[0]<<8|p[1];}
static uint32_t b4(const uint8_t*p){return (uint32_t)p[0]<<24|p[1]<<16|p[2]<<8|p[3];}
static uint64_t mix(uint64_t x){x^=x>>33;x*=0xff51afd7ed558ccdULL;x^=x>>33;x*=0xc4ceb9fe1a85ec53ULL;return x^x>>33;}
static uint64_t qk(uint32_t c,uint16_t cp,uint32_t s,uint16_t tx,uint8_t u){return mix(((uint64_t)c<<32|s)^mix((uint64_t)cp<<24|(uint64_t)tx<<8|u))|1;}
static void val(double ts,uint32_t cl,uint32_t sv,uint8_t u,uint8_t fc,uint16_t ad,uint16_t v){
 uint64_t k=mix(((uint64_t)sv<<32)|(uint64_t)u<<24|(uint64_t)fc<<16|ad)|1;uint32_t i=k&(LN-1);int g=0;while(lt[i].k&&lt[i].k!=k&&g++<64)i=(i+1)&(LN-1);
 int first=lt[i].k!=k;if(!first&&lt[i].v==v)return;V o={ts,cl,sv,u,fc,ad,first?v:lt[i].v,v,first};lt[i].k=k;lt[i].v=v;fwrite(&o,sizeof o,1,vf);}
static void pkt(double ts,uint8_t*f,uint32_t cap){N++;R r;memset(&r,0,sizeof r);r.ts=ts;r.n=N;r.lat=-1;uint32_t o;uint16_t et;
 #define MAC(p) ((uint64_t)b2(p)<<32|b4((p)+2))
 if(link_==1){if(cap<14)return;r.smac=MAC(f+6);et=b2(f+12);o=14;while(et==0x8100&&cap>=o+4){et=b2(f+o+2);o+=4;}}
 else if(link_==113){if(cap<16)return;r.smac=MAC(f+6);et=b2(f+14);o=16;}
 else if(link_==276){if(cap<20)return;r.smac=MAC(f+12);et=b2(f);o=20;}
 else if(link_==101||link_==12){et=0x800;o=0;}else return;
 if(et==0x806&&cap>=o+28&&b2(f+o+2)==0x800){r.proto=254;r.fc=b2(f+o+6);r.smac=MAC(f+o+8);r.src=b4(f+o+14);r.dst=b4(f+o+24);if(r.src)fwrite(&r,sizeof r,1,stdout);return;}
 if(et!=0x800||cap<o+20)return;uint8_t*ip=f+o;uint32_t h=(ip[0]&15)*4,tl=b2(ip+2);if(tl==0)tl=cap-o;r.src=b4(ip+12);r.dst=b4(ip+16);r.proto=ip[9];r.ttl=ip[8];
 if(b2(ip+6)&0x1fff){r.plen=tl-h;fwrite(&r,sizeof r,1,stdout);return;}
 uint8_t*t=ip+h;uint32_t c=cap-o;if(c<h+8)return;
 if(r.proto==6&&c>=h+20){r.sp=b2(t);r.dp=b2(t+2);r.flags=t[13];uint32_t th=(t[12]>>4)*4;int pl=(int)tl-(int)h-(int)th;if(pl<0)pl=0;r.plen=pl;
  if((r.sp==502||r.dp==502)&&pl>=8&&c>=h+th+8){uint8_t*m=t+th;uint32_t av=c-h-th;if(av>(uint32_t)pl)av=pl;uint32_t i=0;int rq=r.dp==502;uint32_t cl=rq?r.src:r.dst,sv=rq?r.dst:r.src;uint16_t cp=rq?r.sp:r.dp;
   while(i+8<=av&&r.nfr<255){uint16_t T=b2(m+i),Z=b2(m+i+4);if(b2(m+i+2)!=0||Z<2||Z>254){r.badlen=1;break;}
    uint8_t u=m[i+6],fc=m[i+7]&0x7f,ex=m[i+7]>>7;uint8_t*d=m+i+8;uint32_t dl=i+6+Z<=av?Z-2:0;
    if(r.nfr==0){r.txid=T;r.fc=fc;r.exc=ex;r.unit=u;if(i+12<=av){r.addr=b2(d);r.qty=b2(d+2);}}
    uint64_t k=qk(cl,cp,sv,T,u);Q*q=&qt[k&(QN-1)];
    if(rq){q->k=k;q->done=0;q->ts=ts;q->fc=fc;q->unit=u;q->addr=dl>=4?b2(d):0;q->qty=dl>=4?b2(d+2):0;
     if(fc==6&&dl>=4)val(ts,cl,sv,u,3,b2(d),b2(d+2));
     else if(fc==16&&dl>=5)for(uint32_t j=0;j<b2(d+2)&&5+2*j+2<=dl;j++)val(ts,cl,sv,u,3,b2(d)+j,b2(d+5+2*j));}
    else if(q->k==k&&!q->done&&q->fc==fc&&ts>=q->ts){q->done=1;if(r.lat<0)r.lat=(float)(ts-q->ts);
     if(!ex&&(fc==3||fc==4)&&dl>=1&&d[0]/2==q->qty)for(uint32_t j=0;j<q->qty&&1+2*j+2<=dl;j++)val(ts,cl,sv,u,fc,q->addr+j,b2(d+1+2*j));
     if(!ex&&(fc==1||fc==2)&&dl>=2){uint16_t b=d[1];if(q->qty<8)b&=(1u<<q->qty)-1;if(dl>=3)b|=d[2]<<8;val(ts,cl,sv,u,fc,q->addr,b);}}
    else if(r.lat<0)r.lat=-2;
    r.nfr++;if(i+6+Z>av){if(av==(uint32_t)pl)r.badlen=1;}i+=6+Z;}
   if(i<av&&!r.badlen&&av==(uint32_t)pl)r.badlen=1;}
 }else if(r.proto==17){r.sp=b2(t);r.dp=b2(t+2);r.plen=b2(t+4)>=8?b2(t+4)-8:0;}else r.plen=tl-h;
 // Siemens S7 on port 102: unit = 0x32 (S7comm) or 0x72 (S7comm-plus), exc = message type, txid = function, addr/qty = data block and byte offset of the first item
 if(r.proto==6&&(r.sp==102||r.dp==102)&&r.plen>=7){uint32_t th=(t[12]>>4)*4;if(c>h+th+17){uint8_t*m=t+th;uint32_t av=c-h-th;uint32_t k=5+m[4];
  if(m[0]==3&&m[1]==0&&k+12<=av&&m[5]==0xf0){uint8_t*s=m+k;uint32_t l=av-k;
   if(s[0]==0x32){r.unit=0x32;r.exc=s[1];uint32_t hd=(s[1]==2||s[1]==3)?12:10;uint32_t pl=b2(s+6);
    if(pl&&hd+pl<=l){uint8_t*q=s+hd;r.txid=q[0];if(s[1]==7&&pl>=8)r.txid=0x700|(q[5]&15)<<4|(q[6]&15);
     if((q[0]==4||q[0]==5)&&s[1]==1&&pl>=14&&q[2]==0x12&&q[4]==0x10){r.addr=b2(q+8)|(q[10]&15)<<12;r.qty=(uint16_t)((q[11]<<16|q[12]<<8|q[13])>>3);}}}
   else if(s[0]==0x72&&l>=9){r.unit=0x72;r.exc=s[4];r.txid=b2(s+7);}}}}
 // "thin": ordinary packets are written once per second and sender, receiver, card, TTL and protocol. Modbus, ARP and connection starts are always kept.
 if(thin&&!r.nfr&&!r.badlen&&!r.unit&&(r.flags&0x12)!=2){uint64_t k=mix(((uint64_t)r.src<<32|r.dst)^mix(r.smac<<16|(uint64_t)r.ttl<<8|r.proto)^mix((uint64_t)ts*4+(r.sp<r.dp)))|1;uint64_t*q=&seen[k&(QN-1)];if(*q==k)return;*q=k;}
 fwrite(&r,sizeof r,1,stdout);}
int main(int ac,char**av){if(ac<2)return 9;thin=ac>2&&!strcmp(av[2],"thin");vf=fopen(av[1],"wb");qt=calloc(QN,sizeof*qt);lt=calloc(LN,sizeof*lt);if(!vf||!qt||!lt)return 9;
 static uint8_t g[24],h[16],buf[1<<20];uint32_t m;
 for(;;){ // several captures may be concatenated only if they are pcapng; classic pcap files are sent one by one
 if(fread(g,1,24,stdin)!=24)break;memcpy(&m,g,4);
 if(m==0x0a0d0d0a){uint32_t bl;memcpy(&bl,g+4,4);if(bl<28||bl>sizeof buf||fread(buf,1,bl-24,stdin)!=bl-24)break;double tsr[64];int ni=0,lk[64];uint32_t bh[2];
  while(fread(bh,1,8,stdin)==8){if(bh[1]<12)return 2;uint32_t l=bh[1]-8;if(l>sizeof buf)return 2;if(fread(buf,1,l,stdin)!=l)break;
   if(bh[0]==1&&ni<64){uint16_t x;memcpy(&x,buf,2);lk[ni]=x;tsr[ni]=1e-6;uint32_t p=8;while(p+4<=l-4){uint16_t c,n;memcpy(&c,buf+p,2);memcpy(&n,buf+p+2,2);if(!c)break;if(c==9){uint8_t v=buf[p+4];double y=1;for(int i=0;i<(v&127);i++)y/=(v&128)?2:10;tsr[ni]=y;}p+=4+((n+3)&~3);}ni++;}
   else if(bh[0]==6&&l>=20){uint32_t v[5];memcpy(v,buf,20);if(v[0]<64&&v[0]<(uint32_t)ni&&v[3]<=l-20){link_=lk[v[0]];pkt((((uint64_t)v[1]<<32)|v[2])*tsr[v[0]],buf+20,v[3]);}}
   else if(bh[0]==0x0a0d0d0a)ni=0;}
  break;}
 double u=m==0xa1b23c4d?1e-9:1e-6;if(m!=0xa1b2c3d4&&m!=0xa1b23c4d)return 3;uint32_t l;memcpy(&l,g+20,4);link_=l&0xffff;
 while(fread(h,1,16,stdin)==16){uint32_t v[4];memcpy(v,h,16);if(v[2]>sizeof buf)return 4;if(fread(buf,1,v[2],stdin)!=v[2])break;
  if(link_==197){ // Endace ERF record: 16 byte header, optional 8 byte extension headers, 2 pad bytes, then the Ethernet frame
   uint32_t o=16;uint8_t t;if(v[2]<18)continue;t=buf[8];if((t&127)!=2)continue;while((t&128)&&o+8<=v[2]){t=buf[o];o+=8;}
   if(o+2>=v[2])continue;link_=1;pkt(v[0]+v[1]*u,buf+o+2,v[2]-o-2);link_=197;continue;}
  pkt(v[0]+v[1]*u,buf,v[2]);}
 break;}
 fclose(vf);return 0;}
