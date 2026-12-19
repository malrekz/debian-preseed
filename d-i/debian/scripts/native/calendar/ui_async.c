/* GTK/GIO client transport. No spawning, service activation, credential
 * access, arbitrary endpoints or GTK widget access from a task thread.
 * The future installed coordinator owns the private socket and policy. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ui_async.h"
#include "private_worker.h"
#include <gio/gio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define INPUT_LIMIT (64u*1024u)
#define OUTPUT_LIMIT (4u*1024u*1024u)
#define TIMEOUT_MS 45000
#define SOCKET_LEAF "/labwc-calendar-native.sock"

struct job {
    char *runtime, *input, *output;
    size_t input_len, output_len;
    int result;
    lc_ui_callback callback;
    void *data;
};

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
    return (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
}
static int wait_connect(int fd, int64_t deadline) {
    for (;;) {
        int64_t now = now_ms();
        if (now<0 || now>=deadline) return 0;
        struct pollfd p = {fd,POLLOUT,0};
        int64_t remaining = deadline-now;
        int rc = poll(&p,1,remaining>INT_MAX?INT_MAX:(int)remaining);
        if (rc<0 && errno==EINTR) continue;
        if (rc!=1 || !(p.revents&POLLOUT) ||
            p.revents&(POLLERR|POLLHUP|POLLNVAL)) return 0;
        int error = 0;
        socklen_t len = sizeof error;
        return !getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) && !error;
    }
}
static int valid_runtime(const char *runtime, uid_t uid, struct stat *info) {
    char resolved[PATH_MAX];
    return realpath(runtime,resolved) && !strcmp(runtime,resolved) &&
        !lstat(runtime,info) && S_ISDIR(info->st_mode) &&
        info->st_uid==uid && (info->st_mode&07777)==0700;
}
static int valid_socket(const char *path,uid_t uid,struct stat *info) {
    return !lstat(path,info) && S_ISSOCK(info->st_mode) && info->st_uid==uid &&
        (info->st_mode&07777)==0600 && info->st_nlink==1;
}
static int same_inode(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
static int connect_owner(const char *runtime,int64_t deadline) {
    uid_t uid = getuid();
    if (!uid || geteuid()!=uid) return -1;
    struct stat root_before,socket_before,root_after,socket_after;
    if (!valid_runtime(runtime,uid,&root_before)) return -1;
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    if (strlen(runtime)+sizeof SOCKET_LEAF>sizeof address.sun_path) return -1;
    g_snprintf(address.sun_path,sizeof address.sun_path,"%s%s",runtime,SOCKET_LEAF);
    if (!valid_socket(address.sun_path,uid,&socket_before)) return -1;
    int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    if (connect(fd,(struct sockaddr *)&address,sizeof address) &&
        (errno!=EINPROGRESS || !wait_connect(fd,deadline))) goto fail;
    struct ucred peer;
    socklen_t len = sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) || len!=sizeof peer ||
        peer.uid!=uid || peer.pid<=1 ||
        !valid_runtime(runtime,uid,&root_after) ||
        !valid_socket(address.sun_path,uid,&socket_after) ||
        !same_inode(&root_before,&root_after) ||
        !same_inode(&socket_before,&socket_after)) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}
static void free_job(gpointer data) {
    struct job *job = data;
    g_free(job->runtime);
    g_free(job->input);
    lc_frame_free(job->output);
    g_free(job);
}
static void run_job(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
    (void)source; (void)cancel;
    struct job *job = data;
    int64_t start = now_ms();
    job->result = -1;
    if (start>=0) {
        int64_t deadline = start+TIMEOUT_MS;
        int fd = connect_owner(job->runtime,deadline);
        if (fd>=0) {
            /* Only connect failure proves no bytes crossed this interface.
             * Every later failure is deliberately outcome-unknown. */
            job->result = lc_frame_send(fd,-1,-1,job->input,job->input_len,deadline);
            if (!job->result) job->result = lc_frame_receive(fd,-1,-1,OUTPUT_LIMIT,
                deadline,&job->output,&job->output_len);
            if (job->result) job->result = -2;
            close(fd);
        }
    }
    g_task_return_boolean(task,TRUE);
}
static void job_done(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source; (void)data;
    GTask *task = G_TASK(result);
    struct job *job = g_task_get_task_data(task);
    if (!g_task_propagate_boolean(task,NULL)) job->result=-2;
    job->callback(job->result,job->output,job->output_len,job->data);
}
int lc_ui_start(const char *runtime,const char *input,size_t length,
                lc_ui_callback callback,void *data) {
    if (!getuid() || getuid()!=geteuid() || !runtime || runtime[0]!='/' ||
        strlen(runtime)>4090 || !input || !length || length>INPUT_LIMIT || !callback)
        return 0;
    struct job *job = g_try_new0(struct job,1);
    if (!job) return 0;
    job->runtime = g_strdup(runtime);
    job->input = g_try_malloc(length);
    if (!job->input) { free_job(job); return 0; }
    memcpy(job->input,input,length);
    job->input_len = length;
    job->callback = callback;
    job->data = data;
    GTask *task = g_task_new(NULL,NULL,job_done,NULL);
    g_task_set_task_data(task,job,free_job);
    /* A closing window does not cancel a dispatched mutation. Application
     * hold/release and the main-context callback own the pending lifetime. */
    g_task_run_in_thread(task,run_job);
    g_object_unref(task);
    return 1;
}
