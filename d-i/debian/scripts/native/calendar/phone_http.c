#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "phone_http.h"
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int rootdir(int fd) {
    struct stat s;
    return fstat(fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==0 && !(s.st_mode&0022);
}
static int open_root_path(const char *path) {
    if (!path || path[0]!='/' || strlen(path)>4095) return -1;
    int fd=open("/",(path[1]?O_PATH:O_RDONLY)|O_DIRECTORY|O_CLOEXEC);
    if (fd<0) return -1;
    if (!rootdir(fd)) { close(fd); return -1; }
    const char *p=path+1;
    while (*p) {
        size_t n=strcspn(p,"/");
        char part[256];
        if (!n || n>=sizeof(part) || (n==1 && *p=='.') ||
            (n==2 && !memcmp(p,"..",2))) { close(fd); return -1; }
        memcpy(part,p,n);part[n]=0;
        int next=openat(fd,part,((p[n] && p[n+1])?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);
        if (next<0) return -1;
        if (!rootdir(next)) { close(next); return -1; }
        fd=next;p+=n;if (*p) ++p;
    }
    return fd;
}
static int same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino &&
        a->st_size==b->st_size && a->st_mode==b->st_mode &&
        a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink &&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
int lc_phone_policy_read(const char *directory,uint32_t gid,char *out,size_t cap) {
    if (!out || cap!=32769 || !gid || getgid()!=gid || getegid()!=gid ||
        !getuid() || getuid()!=geteuid()) return -1;
    int dir=open_root_path(directory);
    if (dir<0) return -1;
    int fd=openat(dir,"plans.conf",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    struct stat a,b,named;
    int result=-1;
    if (fd<0 || fstat(fd,&a) || !S_ISREG(a.st_mode) || a.st_uid!=0 ||
        a.st_gid!=gid || a.st_nlink!=1 || (a.st_mode&07777)!=0640 ||
        a.st_size<=0 || a.st_size>32768) goto done;
    size_t total=0;
    while (total<cap) {
        ssize_t got=read(fd,out+total,cap-total);
        if (got<0 && errno==EINTR) continue;
        if (got<0) goto done;
        if (!got) break;
        total+=(size_t)got;
    }
    if (total!=(size_t)a.st_size || fstat(fd,&b) || !same(&a,&b) ||
        fstatat(dir,"plans.conf",&named,AT_SYMLINK_NOFOLLOW) || !same(&a,&named)) goto done;
    result=(int)total;
done:
    if (fd>=0) close(fd);
    close(dir);
    if (result<0) explicit_bzero(out,cap);
    return result;
}
struct transfer { struct lc_phone_reply *r; size_t headers; int retry_seen; };
static size_t body_cb(char *ptr,size_t size,size_t count,void *opaque) {
    struct transfer *t=opaque;
    if (size && count>SIZE_MAX/size) return 0;
    size_t n=size*count;
    if (n>sizeof(t->r->body)-t->r->body_len) return 0;
    memcpy(t->r->body+t->r->body_len,ptr,n);
    t->r->body_len+=n;return n;
}
static size_t header_cb(char *ptr,size_t size,size_t count,void *opaque) {
    struct transfer *t=opaque;
    if (size && count>SIZE_MAX/size) return 0;
    size_t n=size*count;
    if (n>65536-t->headers) return 0;
    t->headers+=n;
    if (n>=5 && !memcmp(ptr,"HTTP/",5)) {
        t->retry_seen=0;t->r->retry_seconds=0;
    } else if (n>=12 && !strncasecmp(ptr,"Retry-After:",12)) {
        if (t->retry_seen++) return 0;
        size_t i=12;unsigned value=0;int digits=0;
        while (i<n && (ptr[i]==' ' || ptr[i]=='\t')) ++i;
        while (i<n && ptr[i]>='0' && ptr[i]<='9') {
            value=value>120 ? 121 : value*10+(unsigned)(ptr[i]-'0');
            ++i;++digits;
        }
        while (i<n && (ptr[i]==' ' || ptr[i]=='\t' || ptr[i]=='\r' || ptr[i]=='\n')) ++i;
        if (digits && i==n) t->r->retry_seconds=value<5?5:value>120?120:value;
    }
    return n;
}
static unsigned phone_global_refs = 0;

static int phone_curl_global_acquire(void) {
    if (phone_global_refs == 0) {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return -1;
    }
    ++phone_global_refs;
    return 0;
}

static void phone_curl_global_release(void) {
    if (phone_global_refs > 0 && --phone_global_refs == 0) {
        curl_global_cleanup();
    }
}

int lc_phone_post(const char *url,const char *auth,int provider,const char *body,
                  size_t len,long timeout_ms,struct lc_phone_reply *reply) {
    if (!reply) return 1;
    memset(reply,0,sizeof(*reply));
    if (!url || strncmp(url,"https://",8) || strlen(url)>4096 || !auth ||
        strlen(auth)>512 || !body || !len || len>65536 || timeout_ms<1 ||
        timeout_ms>120000 || (provider!=0 && provider!=1)) return 1;
    if (phone_curl_global_acquire()!=0) return 1;
    CURL *easy=NULL;struct curl_slist *headers=NULL,*next=NULL;
    char authorization[536]={0};
    struct transfer t={.r=reply};
    int result=1;
    const curl_version_info_data *version=curl_version_info(CURLVERSION_NOW);
    if (!version || !(version->features&CURL_VERSION_SSL) ||
        !(version->features&CURL_VERSION_ASYNCHDNS)) goto done;
    easy=curl_easy_init();if (!easy) goto done;
#define ADD_HEADER(v) do { next=curl_slist_append(headers,(v));if(!next)goto done;headers=next; } while(0)
#define OPT(k,v) do { if(curl_easy_setopt(easy,(k),(v))!=CURLE_OK)goto done; } while(0)
    ADD_HEADER(provider==0?"Content-Type: application/json":"Content-Type: text/plain; charset=utf-8");
    ADD_HEADER("Expect:");
    if (provider==1) {
        if (!*auth || strpbrk(auth,"\r\n")) goto done;
        int an=snprintf(authorization,sizeof(authorization),"Authorization: Bearer %s",auth);
        if (an<0 || (size_t)an>=sizeof(authorization)) goto done;
        ADD_HEADER(authorization);
    } else if (*auth) goto done;
    OPT(CURLOPT_URL,url);OPT(CURLOPT_PROTOCOLS_STR,"https");
    OPT(CURLOPT_REDIR_PROTOCOLS_STR,"https");
    OPT(CURLOPT_FOLLOWLOCATION,0L);OPT(CURLOPT_MAXREDIRS,0L);
    OPT(CURLOPT_UNRESTRICTED_AUTH,0L);OPT(CURLOPT_PATH_AS_IS,1L);
    OPT(CURLOPT_PROXY,"");OPT(CURLOPT_NOPROXY,"*");
    OPT(CURLOPT_NETRC,(long)CURL_NETRC_IGNORED);
    OPT(CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2);
    OPT(CURLOPT_SSL_VERIFYPEER,1L);OPT(CURLOPT_SSL_VERIFYHOST,2L);
    OPT(CURLOPT_ACCEPT_ENCODING,"identity");
    OPT(CURLOPT_HTTP_CONTENT_DECODING,0L);
    OPT(CURLOPT_MAXFILESIZE_LARGE,(curl_off_t)sizeof(reply->body));
    OPT(CURLOPT_NOSIGNAL,1L);OPT(CURLOPT_HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);
    OPT(CURLOPT_FRESH_CONNECT,1L);OPT(CURLOPT_FORBID_REUSE,1L);
    OPT(CURLOPT_TIMEOUT_MS,timeout_ms);OPT(CURLOPT_CONNECTTIMEOUT_MS,timeout_ms);
    OPT(CURLOPT_HTTPHEADER,headers);OPT(CURLOPT_POST,1L);
    OPT(CURLOPT_POSTFIELDS,body);OPT(CURLOPT_POSTFIELDSIZE_LARGE,(curl_off_t)len);
    OPT(CURLOPT_WRITEFUNCTION,body_cb);OPT(CURLOPT_WRITEDATA,&t);
    OPT(CURLOPT_HEADERFUNCTION,header_cb);OPT(CURLOPT_HEADERDATA,&t);
    /* Once perform begins, every unclassified failure is uncertain. */
    result=2;
    if (curl_easy_perform(easy)==CURLE_OK &&
        curl_easy_getinfo(easy,CURLINFO_RESPONSE_CODE,&reply->status)==CURLE_OK) result=0;
done:
    if (result!=0) {
        explicit_bzero(reply->body,sizeof reply->body);
        reply->body_len=0;
    }
    if (easy) curl_easy_cleanup(easy);
    for (struct curl_slist *h=headers;h;h=h->next)
        if (h->data) explicit_bzero(h->data,strlen(h->data));
    curl_slist_free_all(headers);explicit_bzero(authorization,sizeof(authorization));
    phone_curl_global_release();
    return result;
#undef ADD_HEADER
#undef OPT
}
int lc_phone_fixture(void) {
    struct lc_phone_reply r={0};
    struct transfer t={.r=&r};
    char sample[]="Retry-After: 999\r\n";
    char data[]="ok";
    return header_cb(sample,1,sizeof(sample)-1,&t)==sizeof(sample)-1 &&
        r.retry_seconds==120 && header_cb(sample,1,sizeof(sample)-1,&t)==0 &&
        body_cb(data,1,2,&t)==2 && r.body_len==2 &&
        body_cb(data,1,sizeof(r.body),&t)==0;
}
