/* Owned isolated fixture endpoint only; never linked by installed programs. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
int fixture_ui_listener(const char *runtime) {
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    int n=snprintf(address.sun_path,sizeof address.sun_path,"%s/labwc-calendar-native.sock",runtime);
    if (n<0 || (size_t)n>=sizeof address.sun_path) return -1;
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    mode_t prior=umask(0177);
    int rc=bind(fd,(struct sockaddr *)&address,sizeof address);
    umask(prior);
    if (rc || listen(fd,4)) { close(fd); return -1; }
    return fd;
}
