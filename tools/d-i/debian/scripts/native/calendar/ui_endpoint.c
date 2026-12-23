/* Fixed coordinator socket admission. No bind, unlink, client paths or
 * service management. Same UID is not a substitute for AppArmor role policy. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ui_endpoint.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCKET_LEAF "/labwc-calendar-native.sock"
struct listener {
    int fd;
    uid_t uid;
    char runtime[PATH_MAX];
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct stat root_identity,socket_identity;
};
static int same_inode(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
static int runtime_identity(const char *path,uid_t uid,struct stat *s) {
    char resolved[PATH_MAX];
    return path && path[0]=='/' && realpath(path,resolved) && !strcmp(path,resolved) &&
        !lstat(path,s) && S_ISDIR(s->st_mode) && s->st_uid==uid &&
        (s->st_mode&07777)==0700;
}
static int socket_identity(const char *path,uid_t uid,struct stat *s) {
    return !lstat(path,s) && S_ISSOCK(s->st_mode) && s->st_uid==uid &&
        (s->st_mode&07777)==0600 && s->st_nlink==1;
}
static int socket_matches(int fd,const char *path) {
    int type=0,accepting=0;
    socklen_t len=sizeof type;
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len) || len!=sizeof type ||
        type!=SOCK_STREAM) return 0;
    len=sizeof accepting;
    if (getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&accepting,&len) ||
        len!=sizeof accepting || !accepting) return 0;
    struct sockaddr_un address={0};
    len=sizeof address;
    if (getsockname(fd,(struct sockaddr *)&address,&len) ||
        address.sun_family!=AF_UNIX || address.sun_path[0]!='/' ||
        len>sizeof address || len<=offsetof(struct sockaddr_un,sun_path)) return 0;
    size_t n=len - offsetof(struct sockaddr_un,sun_path);
    return memchr(address.sun_path,0,n) && !strcmp(address.sun_path,path);
}
void *lc_ui_listener_adopt(int fd,const char *runtime,uint32_t uid) {
    if (fd<3 || !uid || getuid()!=uid || geteuid()!=uid || !runtime ||
        strlen(runtime)>=PATH_MAX ||
        strlen(runtime)+sizeof SOCKET_LEAF>sizeof(((struct sockaddr_un *)0)->sun_path))
        return NULL;
    struct listener *l=calloc(1,sizeof *l);
    if (!l) return NULL;
    l->fd=fd; l->uid=uid;
    memcpy(l->runtime,runtime,strlen(runtime)+1);
    memcpy(l->path,runtime,strlen(runtime));
    memcpy(l->path+strlen(runtime),SOCKET_LEAF,sizeof SOCKET_LEAF);
    if (!runtime_identity(l->runtime,uid,&l->root_identity) ||
        !socket_identity(l->path,uid,&l->socket_identity) ||
        !socket_matches(fd,l->path)) goto fail;
    int flags=fcntl(fd,F_GETFL);
    if (flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
        fcntl(fd,F_SETFD,FD_CLOEXEC)) goto fail;
    if (!lc_ui_listener_verify(l)) goto fail;
    return l;
fail:
    /* Caller retains the original FD when adoption is refused. */
    free(l);
    return NULL;
}
int lc_ui_listener_fd(void *handle) {
    struct listener *l=handle;
    return l?l->fd:-1;
}
int lc_ui_listener_verify(void *handle) {
    struct listener *l=handle;
    struct stat root,socket;
    return l && runtime_identity(l->runtime,l->uid,&root) &&
        socket_identity(l->path,l->uid,&socket) &&
        same_inode(&root,&l->root_identity) && same_inode(&socket,&l->socket_identity) &&
        socket_matches(l->fd,l->path);
}
void lc_ui_listener_close(void *handle) {
    struct listener *l=handle;
    if (!l) return;
    close(l->fd);
    free(l);
}
int lc_ui_listener_accept(void *handle) {
    struct listener *l=handle;
    if (!lc_ui_listener_verify(l)) return -1;
    int fd=accept4(l->fd,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if (fd<0) {
        if (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR || errno==ECONNABORTED)
            return -2;
        return -1;
    }
    struct ucred peer;
    socklen_t len=sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
        len!=sizeof peer || peer.uid!=l->uid || peer.pid<=1) {
        close(fd);
        return -3;
    }
    if (!lc_ui_listener_verify(l)) { close(fd); return -1; }
    return fd;
}

int lc_ui_peer_role(int fd) {
    char label[256];
    socklen_t len=sizeof label;
    if (fd<0 || getsockopt(fd,SOL_SOCKET,SO_PEERSEC,label,&len) ||
        len==0 || len>sizeof label) return 0;
    if (label[len-1]=='\0') --len;
    static const char popup[]="labwc-calendar-popup (enforce)";
    static const char ui[]="labwc-calendar-native-ui (enforce)";
    if (len==sizeof popup-1 && !memcmp(label,popup,len)) return 1;
    if (len==sizeof ui-1 && !memcmp(label,ui,len)) return 2;
    return 0;
}
