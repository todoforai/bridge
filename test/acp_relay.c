// Local ACP benchmark: real relay + tfa-acp; stdin/stdout stand in for the backend.
#define _POSIX_C_SOURCE 200809L
#include "shell_relay.h"
#include "json.h"
#include <assert.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static shell_relay_t relay;
static long id;
static int ready;
static int send_frame(void *ctx, const char *json, size_t len) {
    (void)ctx;
    if (strstr(json,"\"shell:open\"")) {
        const char *p; size_t n;
        json_get_obj(json,len,"payload",&p,&n);
        json_get_long(p,n,"streamId",&id);
    } else if (strstr(json,"\"shell:data\"")) {
        const char *b=strstr(json,"\"b64\":\"")+7;
        uint8_t bytes[SHELL_DATA_CHUNK+64];
        size_t n=b64_decode(b,strchr(b,'"')-b,bytes,sizeof bytes);
        fwrite(bytes,1,n,stdout); fflush(stdout);
    }
    return 0;
}
static int online(void *c) { (void)c; return 1; }
static int idle(void *c) { (void)c; return 0; }
int main(int argc, char **argv) {
    if (argc<2) return 2;
    signal(SIGPIPE,SIG_IGN);
    shell_relay_init(&relay,send_frame,idle,online,NULL);
    assert(relay.port);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        char port[16]; snprintf(port,sizeof port,"%u",relay.port);
        setenv("TODOFORAI_BRIDGE_PORT",port,1); setenv("TODOFORAI_API_TOKEN","dst_bench",1);
        setenv("TODOFORAI_TODO_ID","bench",1); setenv("TODOFORAI_BLOCK_ID","bench",1);
        argv[0]="tfa-acp"; execvp(argv[0],argv); _exit(127);
    }
    int status;
    while (!waitpid(pid,&status,WNOHANG)) {
        struct pollfd fds[SHELL_MAX_STREAMS+2]={{.fd=ready?0:-1,.events=POLLIN}};
        size_t n=1;
        shell_relay_fill_pfds(&relay,fds,&n,SHELL_MAX_STREAMS+2);
        if (poll(fds,n,100)<0) continue;
        shell_relay_service(&relay,fds,1,n-1);
        char frame[2*SHELL_DATA_CHUNK+128];
        if (id && !ready) {
            int len=snprintf(frame,sizeof frame,"{\"streamId\":%ld}",id);
            shell_relay_on_ready(&relay,frame,len); ready=1;
        }
        if (fds[0].revents) {
            uint8_t bytes[SHELL_DATA_CHUNK]; ssize_t size=read(0,bytes,sizeof bytes);
            if (size<=0) break;
            int h=snprintf(frame,sizeof frame,"{\"streamId\":%ld,\"b64\":\"",id);
            size_t k=b64_encode(bytes,size,frame+h,sizeof frame-h-3);
            memcpy(frame+h+k,"\"}",3); shell_relay_on_data(&relay,frame,h+k+2);
        }
        shell_relay_tick(&relay);
    }
    shell_relay_close_all(&relay); waitpid(pid,&status,0);
    return WIFEXITED(status)?WEXITSTATUS(status):1;
}
