/* Fixed packaged audio executable. No shell, arbitrary arguments, child
 * process tree, inherited audio destination or state/credential access. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sound_exec.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int trusted_dirs(const char *path) {
    char copy[PATH_MAX];
    size_t n=strlen(path);
    if (!n || n>=sizeof copy || path[0]!='/') return 0;
    memcpy(copy,path,n+1);
    struct stat s;
    if (lstat("/",&s) || !S_ISDIR(s.st_mode) || s.st_uid || s.st_mode&0022) return 0;
    for (char *p=copy+1; *p; ++p) {
        if (*p!='/') continue;
        *p=0;
        if (lstat(copy,&s) || !S_ISDIR(s.st_mode) || s.st_uid || s.st_mode&0022) return 0;
        *p='/';
    }
    return 1;
}
static int packaged_file(const char *path,int executable) {
    struct stat s;
    char resolved[PATH_MAX];
    if (!trusted_dirs(path) || lstat(path,&s) || s.st_uid ||
        !realpath(path,resolved) || !trusted_dirs(resolved) ||
        lstat(resolved,&s) || !S_ISREG(s.st_mode) || s.st_uid ||
        s.st_mode&(0022|S_ISUID|S_ISGID) || s.st_size<=0) return 0;
    return !executable || !access(path,X_OK);
}
static int private_pulse(const char *runtime,uid_t uid,char path[PATH_MAX]) {
    struct stat s;
    char resolved[PATH_MAX],directory[PATH_MAX];
    if (!runtime || runtime[0]!='/' || !realpath(runtime,resolved) ||
        strcmp(runtime,resolved) || lstat(runtime,&s) || !S_ISDIR(s.st_mode) ||
        s.st_uid!=uid || (s.st_mode&07777)!=0700) return 0;
    int n=snprintf(directory,sizeof directory,"%s/pulse",runtime);
    if (n<0 || (size_t)n>=sizeof directory || lstat(directory,&s) ||
        !S_ISDIR(s.st_mode) || s.st_uid!=uid || s.st_mode&0022) return 0;
    n=snprintf(path,PATH_MAX,"%s/native",directory);
    return n>0 && n<PATH_MAX && !lstat(path,&s) && S_ISSOCK(s.st_mode) && s.st_uid==uid;
}
int lc_sound_exec(const char *player,const char *asset,const char *home,
                  const char *runtime,uint32_t uid) {
    if (!uid || getuid()!=uid || geteuid()!=uid || !player || !asset || !home ||
        !runtime || !packaged_file(player,1) || !packaged_file(asset,0)) return -1;
    struct stat s;
    char resolved[PATH_MAX],socket[PATH_MAX];
    if (!realpath(home,resolved) || strcmp(home,resolved) || lstat(home,&s) ||
        !S_ISDIR(s.st_mode) || s.st_uid!=uid || !private_pulse(runtime,uid,socket)) return -1;
    char destination[PATH_MAX+32],home_env[PATH_MAX+8],runtime_env[PATH_MAX+32];
    int a=snprintf(destination,sizeof destination,"--server=unix:%s",socket);
    int b=snprintf(home_env,sizeof home_env,"HOME=%s",home);
    int c=snprintf(runtime_env,sizeof runtime_env,"XDG_RUNTIME_DIR=%s",runtime);
    if (a<0 || (size_t)a>=sizeof destination || b<0 || (size_t)b>=sizeof home_env ||
        c<0 || (size_t)c>=sizeof runtime_env) return -1;
    /* The inherited channel was already admitted and closed. Direct exec
     * preserves the parent's pidfd and parent-death signal. Explicit local
     * server and client config prevent ambient server/proxy/autospawn policy.
     * Alarm is an additional bound; the parent also monitors the pidfd. */
    struct sigaction action={0};
    action.sa_handler=SIG_DFL;
    sigset_t mask;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM,&action,NULL) ||
        sigemptyset(&mask) || sigaddset(&mask,SIGALRM) ||
        sigprocmask(SIG_UNBLOCK,&mask,NULL)) return -1;
    alarm(15);
    char *argv[]={(char *)player,destination,"--client-name=Labwc Reminders",(char *)asset,NULL};
    char *env[]={"PATH=/usr/bin:/bin","LC_ALL=C.UTF-8","PULSE_CLIENTCONFIG=/dev/null",
                 home_env,runtime_env,NULL};
    execve(player,argv,env);
    alarm(0);
    return -1;
}
