#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "extension_async.h"
#include "../labwc-appearance/safe_fs.h"
#include "../labwc-appearance/bounded_transport.h"
#include <gio/gio.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits.h>

#define SOURCE_LIMIT (64u * 1024u)
#define OUTPUT_LIMIT 4096u
#define CONFIG ".config/labwc-calendar/presentation.lua"
#define WORKER "labwc-calendar-extension-worker"

typedef struct {
    char *home,*worker;
    uid_t uid;
    lc_extension_cb callback;
    void *data;
    char output[OUTPUT_LIMIT];
    size_t length;
    int result;
} Job;

static void job_free(gpointer data) {
    Job *j=data;
    g_free(j->home);
    g_free(j->worker);
    g_free(j);
}

/* No writable ancestor, symlink, set-id bit or caller-owned executable.
 * A root-owned replacement during dispatch is a trusted installer change. */
static int trusted_worker(const char *worker) {
    char parent[PATH_MAX];
    size_t len=strnlen(worker,sizeof parent);
    if (!len || len>=sizeof parent || worker[0]!='/') return 0;
    const char *leaf=strrchr(worker,'/');
    if (!leaf || strcmp(leaf+1,WORKER) || leaf==worker) return 0;
    size_t plen=(size_t)(leaf-worker);
    memcpy(parent,worker,plen);parent[plen]=0;
    int root=ap_tree_open(parent,0,0);
    if (root<0) return 0;
    struct stat s;
    int ok=!fstatat(root,WORKER,&s,AT_SYMLINK_NOFOLLOW) &&
      S_ISREG(s.st_mode) && s.st_uid==0 && s.st_gid==0 &&
      !(s.st_mode&(S_ISUID|S_ISGID|0022)) && (s.st_mode&0111);
    close(root);
    return ok;
}

static void evaluate(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
    (void)source;(void)cancel;
    Job *j=data;
    j->result=-1;
    char *script=NULL;
    size_t size=0;
    int root=ap_tree_open(j->home,j->uid,0);
    if (root<0) goto done;
    int rc=ap_tree_read(root,j->uid,CONFIG,SOURCE_LIMIT,0600|AP_READ_NONEXEC,&script,&size);
    close(root);
    if (rc==AP_FS_MISSING || rc==-ENOENT) { j->result=1;goto done; }
    if (rc || !size || memchr(script,0,size) || !trusted_worker(j->worker)) goto done;
    char *args[]={j->worker,NULL};
    char *env[]={"PATH=/usr/bin:/bin","LC_ALL=C",NULL};
    char diagnostic[OUTPUT_LIMIT];
    size_t diag_size=0;
    int status=-1;
    rc=ap_capture_command(args,env,script,size,j->output,&j->length,
                          diagnostic,&diag_size,OUTPUT_LIMIT,5000,&status);
    if (rc==AP_TRANSPORT_UNKNOWN) j->result=AP_TRANSPORT_UNKNOWN;
    else if (!rc && !status && !diag_size && j->length) j->result=0;
done:
    ap_tree_free(script);
    if (j->result) j->length=0;
    g_task_return_boolean(task,TRUE);
}

static void completed(GObject *source,GAsyncResult *result,gpointer data) {
    (void)source;(void)data;
    GTask *task=G_TASK(result);
    Job *j=g_task_get_task_data(task);
    if (!g_task_propagate_boolean(task,NULL)) j->result=-1;
    j->callback(j->result,j->output,j->result?0:j->length,j->data);
}

int lc_extension_start(const char *home,const char *worker,lc_extension_cb cb,void *data) {
    if (!home || !worker || !cb || home[0]!='/' || worker[0]!='/' ||
        strnlen(home,PATH_MAX)>=PATH_MAX || strnlen(worker,PATH_MAX)>=PATH_MAX ||
        !getuid() || getuid()!=geteuid() || getgid()!=getegid()) return 0;
    Job *j=g_try_new0(Job,1);
    if (!j) return 0;
    j->uid=getuid();j->home=g_strdup(home);j->worker=g_strdup(worker);
    j->callback=cb;j->data=data;
    GTask *task=g_task_new(NULL,NULL,completed,NULL);
    g_task_set_task_data(task,j,job_free);
    g_task_run_in_thread(task,evaluate);
    g_object_unref(task);
    return 1;
}
