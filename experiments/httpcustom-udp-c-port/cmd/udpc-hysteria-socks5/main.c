#define _POSIX_C_SOURCE 200809L
#include "udpc_socks5.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static volatile sig_atomic_t stopped=0;
static void on_signal(int s){(void)s;stopped=1;}
static const char*envv(const char*n,const char*d){const char*v=getenv(n);return v&&*v?v:d;}
static int env_u64(const char*n,uint64_t d,uint64_t*out){const char*v=getenv(n);char*e=NULL;unsigned long long x;if(!v||!*v){*out=d;return 0;}errno=0;x=strtoull(v,&e,10);if(errno||e==v||*e)return-1;*out=x;return 0;}
int main(void){
 struct udpc_hysteria_config c;struct udpc_hysteria_client*client=NULL;struct udpc_hysteria_result r;struct sigaction sa;char error[512];
 const char*listen=envv("HC_UDP_SOCKS5_LISTEN","127.0.0.1:1080");
 memset(&c,0,sizeof(c));c.transport.server_host=envv("HC_UDP_SERVER","");c.transport.port_spec=envv("HC_UDP_PORTS","1-65535");
 c.transport.server_name=envv("HC_UDP_SNI","");c.transport.allow_insecure=!strcmp(envv("HC_UDP_ALLOW_INSECURE","false"),"true");
 c.transport.timeout_ms=10000;c.username=envv("HC_UDP_USERNAME","");c.password=envv("HC_UDP_PASSWORD","");
 if(!*c.transport.server_host||!*c.username||!*c.password){fprintf(stderr,"ERROR: set HC_UDP_SERVER, HC_UDP_USERNAME and HC_UDP_PASSWORD\n");return 2;}
 if(env_u64("HC_UDP_SEND_BPS",10000000,&c.send_bps)||env_u64("HC_UDP_RECV_BPS",10000000,&c.recv_bps)){fprintf(stderr,"ERROR: rate limits must be unsigned integers\n");return 2;}
 memset(&sa,0,sizeof(sa));sa.sa_handler=on_signal;sigemptyset(&sa.sa_mask);(void)sigaction(SIGINT,&sa,NULL);(void)sigaction(SIGTERM,&sa,NULL);
 if(udpc_hysteria_connect(&c,&client,&r,error,sizeof(error))){fprintf(stderr,"ERROR: FastSSH connect: %s\n",error);return 1;}
 printf("Connected to FastSSH UDP Custom; session_id=%u\n",r.session_id);
 if(udpc_socks5_serve(client,listen,&stopped,error,sizeof(error))){fprintf(stderr,"ERROR: SOCKS5: %s\n",error);udpc_hysteria_close(client);return 1;}
 udpc_hysteria_close(client);return 0;
}
