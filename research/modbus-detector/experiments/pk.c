// pcap/pcapng(basic) stdin -> fixed records of IPv4 packets. Modbus/TCP MBAP+PDU header parse on port 502.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#pragma pack(1)
typedef struct{double ts;uint32_t src,dst;uint16_t sp,dp;uint8_t proto,flags;uint16_t plen;uint8_t nfr,fc,badlen,exc;uint16_t txid,addr,qty;uint32_t n,smac;}R; //46
static uint16_t b2(const uint8_t*p){return p[0]<<8|p[1];}
static uint32_t b4(const uint8_t*p){return (uint32_t)p[0]<<24|p[1]<<16|p[2]<<8|p[3];}
static int link_; static uint32_t N=0;
static void pkt(double ts,uint8_t*f,uint32_t cap){N++;R r;memset(&r,0,sizeof r);r.ts=ts;r.n=N;if(link_==1&&cap>=14)r.smac=b4(f+8);uint32_t o;uint16_t et;
 if(link_==1){if(cap<14)return;et=b2(f+12);o=14;while(et==0x8100&&cap>=o+4){et=b2(f+o+2);o+=4;}}
 else if(link_==113){if(cap<16)return;et=b2(f+14);o=16;}
 else if(link_==276){if(cap<20)return;et=b2(f);o=20;}
 else if(link_==101||link_==12){et=0x800;o=0;}else return;
 if(et!=0x800||cap<o+20)return;uint8_t*ip=f+o;uint32_t h=(ip[0]&15)*4,tl=b2(ip+2);if(tl==0)tl=cap-o;r.src=b4(ip+12);r.dst=b4(ip+16);r.proto=ip[9];
 if(b2(ip+6)&0x1fff){r.plen=tl-h;fwrite(&r,sizeof r,1,stdout);return;}
 uint8_t*t=ip+h;uint32_t c=cap-o;if(c<h+8){return;}
 if(r.proto==6&&c>=h+20){r.sp=b2(t);r.dp=b2(t+2);r.flags=t[13];uint32_t th=(t[12]>>4)*4;int pl=(int)tl-(int)h-(int)th;if(pl<0)pl=0;r.plen=pl;
  if((r.sp==502||r.dp==502)&&pl>=8&&c>=h+th+8){uint8_t*m=t+th;uint32_t av=c-h-th;if(av>(uint32_t)pl)av=pl;uint32_t i=0;
   while(i+8<=av&&r.nfr<255){uint16_t L=b2(m+i+4);if(b2(m+i+2)!=0||L<2||L>254){r.badlen=1;break;}
    if(r.nfr==0){r.txid=b2(m+i);r.fc=m[i+7]&0x7f;r.exc=m[i+7]>>7;if(i+12<=av){r.addr=b2(m+i+8);r.qty=b2(m+i+10);}}
    r.nfr++;if(i+6+L>av){if(av==(uint32_t)pl)r.badlen=1;}i+=6+L;}
   if(i<av&&!r.badlen&&av==(uint32_t)pl)r.badlen=1;}
 }else if(r.proto==17){r.sp=b2(t);r.dp=b2(t+2);r.plen=b2(t+4)>=8?b2(t+4)-8:0;}else r.plen=tl-h;
 fwrite(&r,sizeof r,1,stdout);}
int main(){static uint8_t g[24],h[16];static uint8_t buf[1<<20];if(fread(g,1,24,stdin)!=24)return 1;uint32_t m;memcpy(&m,g,4);
 if(m==0x0a0d0d0a){ // pcapng: SHB
  uint32_t bl;memcpy(&bl,g+4,4);fread(buf,1,bl-24,stdin);double tsr[64];int ni=0,lk[64];
  uint32_t bh[2];while(fread(bh,1,8,stdin)==8){uint32_t L=bh[1]-8;if(L>sizeof buf)return 2;if(fread(buf,1,L,stdin)!=L)break;
   if(bh[0]==1&&ni<64){uint16_t l;memcpy(&l,buf,2);lk[ni]=l;tsr[ni]=1e-6;uint32_t p=8;while(p+4<=L-4){uint16_t c,n;memcpy(&c,buf+p,2);memcpy(&n,buf+p+2,2);if(!c)break;if(c==9){uint8_t v=buf[p+4];double x=1;for(int i=0;i<(v&127);i++)x/=(v&128)?2:10;tsr[ni]=x;}p+=4+((n+3)&~3);}ni++;}
   else if(bh[0]==6){uint32_t v[5];memcpy(v,buf,20);link_=lk[v[0]];pkt((((uint64_t)v[1]<<32)|v[2])*tsr[v[0]],buf+20,v[3]);}
   else if(bh[0]==0x0a0d0d0a)ni=0;}
  fprintf(stderr,"%u\n",N);return 0;}
 double u=m==0xa1b23c4d?1e-9:1e-6;if(m!=0xa1b2c3d4&&m!=0xa1b23c4d)return 3;uint32_t l;memcpy(&l,g+20,4);link_=l&0xffff;
 while(fread(h,1,16,stdin)==16){uint32_t v[4];memcpy(v,h,16);if(v[2]>sizeof buf){fprintf(stderr,"bad len\n");return 4;}if(fread(buf,1,v[2],stdin)!=v[2])break;pkt(v[0]+v[1]*u,buf,v[2]);}
 fprintf(stderr,"%u link%d\n",N,link_);return 0;}
