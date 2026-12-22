#include <arpa/inet.h>
#include <stdio.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

static struct sockaddr_in endpoint(int port, unsigned ip) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(ip);
    a.sin_port = htons(port);
    return a;
}

int main(int argc, char **argv) {
    if (argc != 4 && argc != 5) return 1;
    int udp = strcmp(argv[2],"udp") == 0;
    int fd = socket(AF_INET,udp ? SOCK_DGRAM : SOCK_STREAM,0);
    if (fd < 0) { perror("socket"); return 2; }
    char data[64] = {0};
    if (strcmp(argv[1],"occupied") == 0 || strcmp(argv[1],"rebind") == 0) {
        struct sockaddr_in a = endpoint(9090,INADDR_ANY);
        int rc = bind(fd,(struct sockaddr *)&a,sizeof(a));
        if (strcmp(argv[1],"occupied") == 0) return rc == -1 && errno == EADDRINUSE ? 0 : 13;
        return rc == 0 ? 0 : 14;
    }
    if (strcmp(argv[1],"listen") == 0) {
        struct sockaddr_in a = endpoint(9090,INADDR_ANY);
        if (bind(fd,(struct sockaddr *)&a,sizeof(a))) { perror("bind"); return 3; }
        if (!udp && listen(fd,8)) { perror("listen"); return 4; }
        int local = socket(AF_INET,udp ? SOCK_DGRAM : SOCK_STREAM,0);
        struct sockaddr_in lo = endpoint(9091,INADDR_LOOPBACK);
        if (bind(local,(struct sockaddr *)&lo,sizeof(lo)) || (!udp && listen(local,8))) return 18;
        puts("listening");
        fflush(stdout);
        for (;;) {
            if (udp) {
                struct sockaddr_in peer = {0};
                socklen_t size = sizeof(peer);
                if (recvfrom(fd,data,sizeof(data),0,(struct sockaddr *)&peer,&size) < 0) return 5;
                if (sendto(fd,argv[3],strlen(argv[3]),0,(struct sockaddr *)&peer,size) < 0) return 6;
            } else {
                int client = accept(fd,NULL,NULL);
                if (client < 0) return 7;
                if (argc == 5 && !strcmp(argv[4],"fork")) {
                    pid_t worker = fork();
                    if (worker < 0) return 22;
                    if (worker) { close(client); continue; }
                    close(fd);
                    usleep(10000);
                    // A quiet TCP client must not mask a readable local socket.
                    int pair[2];
                    if (read(client,data,5) != 5 || socketpair(AF_UNIX,SOCK_STREAM,0,pair)) _exit(23);
                    struct pollfd fds[] = {{client,POLLIN,0},{pair[0],POLLIN,0}};
                    if (poll(fds,2,0) != 0 || write(pair[1],"x",1) != 1) _exit(24);
                    if (poll(fds,2,500) != 1 || fds[0].revents || !(fds[1].revents & POLLIN)) _exit(25);
                    close(pair[0]); close(pair[1]);
                    if (write(client,argv[3],strlen(argv[3])) < 0) _exit(26);
                    _exit(0);
                }
                if (read(client,data,sizeof(data)) > 0) write(client,argv[3],strlen(argv[3]));
                close(client);
            }
        }
    }
    if (strcmp(argv[1],"deny") == 0) {
        struct sockaddr_in denied = endpoint(atoi(argv[3]),INADDR_LOOPBACK);
        return connect(fd,(struct sockaddr *)&denied,sizeof(denied)) == 0 ? 8 : 0;
    }
    struct sockaddr_in target = endpoint(9090,INADDR_LOOPBACK);
    if (argc==5 && inet_pton(AF_INET,argv[4],&target.sin_addr)!=1) return 19;
    if (!strcmp(argv[1],"private")) {
        target.sin_port=htons(9091);
        int ok=connect(fd,(struct sockaddr *)&target,sizeof(target))==0;
        return ok==(argc==4) ? 0 : 20;
    }
    if (!strcmp(argv[1],"foreign")) {
        return bind(fd,(struct sockaddr *)&target,sizeof(target))==-1 && errno==EADDRNOTAVAIL ? 0 : 21;
    }
    if (!strcmp(argv[1],"zero")) {
        struct sockaddr_in src = endpoint(0,INADDR_LOOPBACK);
        if (bind(fd,(struct sockaddr *)&src,sizeof(src))) return 9;
    }
    if (!strcmp(argv[1],"sendto")) {
        if (sendto(fd,"ping",4,0,(struct sockaddr *)&target,sizeof(target))!=4) return 15;
    } else {
        if (connect(fd,(struct sockaddr *)&target,sizeof(target))) { perror("connect"); return 10; }
        if (write(fd,"ping",4)!=4) return 11;
    }
    struct sockaddr_in local = {0};
    socklen_t len = sizeof(local);
    if (getsockname(fd,(struct sockaddr *)&local,&len) || len!=sizeof(local) ||
        local.sin_family!=AF_INET || !local.sin_port) return 16;
    unsigned lip = ntohl(local.sin_addr.s_addr);
    int ip_ok = strcmp(argv[1],"zero") == 0 ? (lip == INADDR_LOOPBACK) : (lip == INADDR_LOOPBACK || (lip >> 24) == 10);
    if (!ip_ok) return 16;
    if (read(fd,data,sizeof(data)-1)<=0) return 17;
    puts(data);
    return strcmp(data,argv[3]) ? 12 : 0;
}
