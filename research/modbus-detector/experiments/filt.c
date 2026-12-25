#include <stdio.h>
#include <stdint.h>
#include <string.h>
// ICS-Flow only: thin the attacker's nmap -p- scans to ports <=1024 or multiples of 20.
int main(){uint8_t g[24],h[16];static uint8_t b[1<<20];fread(g,1,24,stdin);fwrite(g,1,24,stdout);
while(fread(h,1,16,stdin)==16){uint32_t c;memcpy(&c,h+8,4);if(fread(b,1,c,stdin)!=c)break;int keep=1;
 if(c>=38&&b[12]==8&&b[13]==0&&b[23]==6){uint8_t*t=b+14+(b[14]&15)*4;int sp=t[0]<<8|t[1],dp=t[2]<<8|t[3];uint8_t a[4]={192,168,0,41};int p=-1;
  if(!memcmp(b+26,a,4))p=dp;else if(!memcmp(b+30,a,4))p=sp; if(p>1024&&p%20)keep=0;}
 if(keep){fwrite(h,1,16,stdout);fwrite(b,1,c,stdout);}}return 0;}
