#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static int wr(int fd,const uint8_t*p,size_t n){while(n){ssize_t x=send(fd,p,n,MSG_NOSIGNAL);if(x<0&&errno==EINTR)continue;if(x<=0)return-1;p+=x;n-=(size_t)x;}return 0;}
static int rd(int fd,uint8_t*p,size_t n){while(n){struct pollfd f={fd,POLLIN,0};ssize_t x;if(poll(&f,1,8000)<=0)return-1;x=recv(fd,p,n,0);if(x<=0)return-1;p+=x;n-=(size_t)x;}return 0;}
static int greet(int fd){uint8_t h[3]={5,1,0},r[2];if(wr(fd,h,3)||rd(fd,r,2)||r[0]!=5||r[1]!=0)return-1;return 0;}
static int reply(int fd){uint8_t h[4],tail[258];size_t n;if(rd(fd,h,4)||h[0]!=5||h[1]!=0||h[2])return-1;if(h[3]==1)n=6;else if(h[3]==4)n=18;else if(h[3]==3){uint8_t l;if(rd(fd,&l,1))return-1;n=(size_t)l+2;}else return-1;return rd(fd,tail,n);}
static int tcp_test(void){
 int fd=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in a;uint8_t req[18],buf[2048];size_t used=0;const char http[]="HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";int ok=0;
 if (fd < 0) return -1;
 memset(&a, 0, sizeof(a));
 a.sin_family = AF_INET;
 a.sin_port = htons(1080);
 (void)inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
 if(connect(fd,(struct sockaddr*)&a,sizeof(a))||greet(fd))goto done;
 req[0]=5;req[1]=1;req[2]=0;req[3]=3;req[4]=11;memcpy(req+5,"example.com",11);req[16]=0;req[17]=80;
 if(wr(fd,req,sizeof(req))||reply(fd)||wr(fd,(const uint8_t*)http,sizeof(http)-1))goto done;
 while(used<sizeof(buf)-1){struct pollfd f={fd,POLLIN,0};ssize_t n;if(poll(&f,1,8000)<=0)goto done;n=recv(fd,buf+used,sizeof(buf)-1-used,0);if(n<=0)goto done;used+=(size_t)n;buf[used]=0;if(strchr((char*)buf,'\n'))break;}
 if(strncmp((char*)buf,"HTTP/1.",7))goto done;
 printf("PASS: C SOCKS5 TCP CONNECT; target=example.com:80 response=%.*s",(int)(strchr((char*)buf,'\n')-(char*)buf),buf);ok=1;
done:close(fd);return ok?0:-1;
}
static int udp_test(void){
 int ctl=-1,u=-1,ok=-1;struct sockaddr_in a,relay;uint8_t assoc[10]={5,3,0,1,0,0,0,0,0,0},h[4],tail[6],q[128],r[2048];size_t p=0;ssize_t n;uint16_t id=0x6a31;
 ctl=socket(AF_INET,SOCK_STREAM,0);if(ctl<0)goto done;memset(&a,0,sizeof(a));a.sin_family=AF_INET;a.sin_port=htons(1080);(void)inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);
 if(connect(ctl,(struct sockaddr*)&a,sizeof(a))||greet(ctl)||wr(ctl,assoc,sizeof(assoc))||rd(ctl,h,4)||h[0]!=5||h[1]||h[3]!=1||rd(ctl,tail,6))goto done;
 u=socket(AF_INET,SOCK_DGRAM,0);if(u<0)goto done;memset(&relay,0,sizeof(relay));relay.sin_family=AF_INET;memcpy(&relay.sin_addr,tail,4);memcpy(&relay.sin_port,tail+4,2);
 q[p++]=0;q[p++]=0;q[p++]=0;q[p++]=1;q[p++]=1;q[p++]=1;q[p++]=1;q[p++]=1;q[p++]=0;q[p++]=53;
 q[p++]=(uint8_t)(id>>8);q[p++]=(uint8_t)id;
 q[p++]=1;q[p++]=0; /* flags: RD */
 q[p++]=0;q[p++]=1; /* QDCOUNT */
 q[p++]=0;q[p++]=0;q[p++]=0;q[p++]=0;q[p++]=0;q[p++]=0; /* AN/NS/AR */
 q[p++]=7;memcpy(q+p,"example",7);p+=7;q[p++]=3;memcpy(q+p,"com",3);p+=3;
 q[p++]=0;q[p++]=0;q[p++]=1;q[p++]=0;q[p++]=1;
 if(sendto(u,q,p,0,(struct sockaddr*)&relay,sizeof(relay))!=(ssize_t)p)goto done;
 {struct pollfd f={u,POLLIN,0};if(poll(&f,1,8000)<=0)goto done;}
 n=recv(u,r,sizeof(r),0);
 if(n<22||r[0]||r[1]||r[2]||r[3]!=1||r[4]!=1||r[5]!=1||r[6]!=1||r[7]!=1||r[8]||r[9]!=53||
    r[10]!=(uint8_t)(id>>8)||r[11]!=(uint8_t)id||!(r[12]&0x80)||(r[13]&0x0f))goto done;
 printf("PASS: C SOCKS5 UDP ASSOCIATE DNS; resolver=1.1.1.1:53 response_bytes=%zd rcode=0\n",n-10);ok=0;
done:if(u>=0)close(u);if(ctl>=0)close(ctl);return ok;
}
int main(void){if(tcp_test()){fprintf(stderr,"FAIL: SOCKS5 TCP CONNECT\n");return 1;}if(udp_test()){fprintf(stderr,"FAIL: SOCKS5 UDP ASSOCIATE DNS\n");return 1;}return 0;}
