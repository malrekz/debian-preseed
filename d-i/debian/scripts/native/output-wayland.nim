# Direct wlroots output-management transport for the native topology owner.
# This module owns connection-local object identity, event generations and
# one-shot configuration acknowledgement. It never writes state or services.
# Bind version 1 deliberately: no dependence on v2/v3/v4 optional metadata.
# The Wayland client library owns decoding, object IDs and socket framing.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native output transport target".}
import std/[os, posix, sets, strutils]
{.passL: "-l:libwayland-client.so.0".}

# The five public libwayland ABI records/functions below are stable in both
# supported Debian suites; use the versioned runtime soname already selected
# by every desktop role. The protocol descriptors are the v1 wire signatures.
{.emit: """
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
struct wl_proxy;
struct wl_display;
struct wl_interface;
struct wl_message {
    const char *name, *signature;
    const struct wl_interface **types;
};
struct wl_interface {
    const char *name;
    int version, method_count;
    const struct wl_message *methods;
    int event_count;
    const struct wl_message *events;
};
extern const struct wl_interface wl_registry_interface,wl_output_interface,wl_callback_interface;
extern struct wl_display *wl_display_connect(const char *);
extern void wl_display_disconnect(struct wl_display *);
extern int wl_display_get_fd(struct wl_display *);
extern int wl_display_prepare_read(struct wl_display *);
extern void wl_display_cancel_read(struct wl_display *);
extern int wl_display_read_events(struct wl_display *);
extern int wl_display_dispatch_pending(struct wl_display *);
extern int wl_display_flush(struct wl_display *);
extern int wl_proxy_add_listener(struct wl_proxy *,void (**)(void),void *);
extern void wl_proxy_destroy(struct wl_proxy *);
extern struct wl_proxy *wl_proxy_marshal_flags(struct wl_proxy *,uint32_t,
    const struct wl_interface *,uint32_t,uint32_t,...);
static const struct wl_interface manager_if, head_if, mode_if, config_if, config_head_if;
static const struct wl_interface power_manager_if,power_if;
static const struct wl_interface *create_types[]={&config_if,NULL};
static const struct wl_interface *head_types[]={&head_if};
static const struct wl_interface *mode_types[]={&mode_if};
static const struct wl_interface *enable_types[]={&config_head_if,&head_if};
static const struct wl_message manager_requests[]={
    {"create_configuration","nu",create_types},{"stop","",NULL}};
static const struct wl_message manager_events[]={
    {"head","n",head_types},{"done","u",NULL},{"finished","",NULL}};
static const struct wl_message head_events[]={
    {"name","s",NULL},{"description","s",NULL},{"physical_size","ii",NULL},
    {"mode","n",mode_types},{"enabled","i",NULL},{"current_mode","o",mode_types},
    {"position","ii",NULL},{"transform","i",NULL},{"scale","f",NULL},
    {"finished","",NULL}};
static const struct wl_message mode_events[]={
    {"size","ii",NULL},{"refresh","i",NULL},{"preferred","",NULL},{"finished","",NULL}};
static const struct wl_message config_requests[]={
    {"enable_head","no",enable_types},{"disable_head","o",head_types},
    {"apply","",NULL},{"test","",NULL},{"destroy","",NULL}};
static const struct wl_message config_events[]={
    {"succeeded","",NULL},{"failed","",NULL},{"cancelled","",NULL}};
static const struct wl_message config_head_requests[]={
    {"set_mode","o",mode_types},{"set_custom_mode","iii",NULL},
    {"set_position","ii",NULL},{"set_transform","i",NULL},{"set_scale","f",NULL}};
static const struct wl_interface manager_if={"zwlr_output_manager_v1",1,2,manager_requests,3,manager_events};
static const struct wl_interface head_if={"zwlr_output_head_v1",1,0,NULL,10,head_events};
static const struct wl_interface mode_if={"zwlr_output_mode_v1",1,0,NULL,4,mode_events};
static const struct wl_interface config_if={"zwlr_output_configuration_v1",1,5,config_requests,3,config_events};
static const struct wl_interface config_head_if={"zwlr_output_configuration_head_v1",1,5,config_head_requests,0,NULL};

/* zwlr_output_power_management_v1. Bind wl_output at version 4 to use
 * the compositor-provided connector name, never a guessed global ID. */
static const struct wl_interface *power_types[]={&power_if,&wl_output_interface};
static const struct wl_message power_manager_requests[]={
    {"get_output_power","no",power_types},{"destroy","",NULL}};
static const struct wl_message power_requests[]={
    {"set_mode","u",NULL},{"destroy","",NULL}};
static const struct wl_message power_events[]={
    {"mode","u",NULL},{"failed","",NULL}};
static const struct wl_interface power_manager_if={
    "zwlr_output_power_manager_v1",1,2,power_manager_requests,0,NULL};
static const struct wl_interface power_if={
    "zwlr_output_power_v1",1,2,power_requests,2,power_events};

#define OT_HEADS 64
#define OT_MODES 512
struct ot_client;
struct ot_head;
struct ot_mode {
    struct ot_head *head;
    struct wl_proxy *proxy;
    int32_t width,height,mhz,preferred;
};
struct ot_head {
    struct ot_client *client;
    struct wl_proxy *proxy,*current;
    char name[257];
    int32_t enabled,x,y,transform,scale;
    unsigned fields;
    struct ot_mode modes[OT_MODES];
};
struct ot_output {
    struct ot_client *client;
    struct wl_proxy *proxy,*power;
    uint32_t global;
    char name[257];
    int done,selected,mode,failed;
};
struct ot_client {
    struct wl_display *display;
    struct wl_proxy *barrier,*power_manager;
    int barrier_done;
    uint32_t power_manager_name;
    int power_active,power_requested,power_target,power_invalid;
    struct ot_output outputs[OT_HEADS];
    struct wl_proxy *registry,*manager,*config,*configured[OT_HEADS];
    uint32_t manager_name,serial;
    uint64_t generation;
    int dirty,invalid,ack;
    struct ot_head heads[OT_HEADS];
};
struct ot_view {
    char name[257];
    int32_t slot,enabled,x,y,transform,scale,current,mode_count;
};
struct ot_mode_view { int32_t slot,width,height,mhz,preferred; };
struct ot_desired { int32_t slot,enabled,mode,x,y,transform,scale; };

static void ot_dirty(struct ot_head *head) { head->client->dirty=1; }
static int ot_name_valid(const char *s) {
    if (!s || !*s || strnlen(s,257)>256) return 0;
    for (;*s;s++) if (!((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||
        (*s>='0'&&*s<='9')||*s=='.'||*s=='_'||*s=='-')) return 0;
    return 1;
}
static void ot_mode_size(void *data,struct wl_proxy *proxy,int32_t w,int32_t h) {
    struct ot_mode *m=data; (void)proxy;
    m->width=w;m->height=h;ot_dirty(m->head);
}
static void ot_mode_refresh(void *data,struct wl_proxy *proxy,int32_t mhz) {
    struct ot_mode *m=data;(void)proxy;m->mhz=mhz;ot_dirty(m->head);
}
static void ot_mode_preferred(void *data,struct wl_proxy *proxy) {
    struct ot_mode *m=data;(void)proxy;m->preferred=1;ot_dirty(m->head);
}
static void ot_mode_finished(void *data,struct wl_proxy *proxy) {
    struct ot_mode *m=data;
    if (m->head->current==proxy) m->head->current=NULL;
    ot_dirty(m->head);m->proxy=NULL;wl_proxy_destroy(proxy);
}
static void (*mode_listener[])(void)={
    (void(*)(void))ot_mode_size,(void(*)(void))ot_mode_refresh,
    (void(*)(void))ot_mode_preferred,(void(*)(void))ot_mode_finished};
static void ot_head_name(void *data,struct wl_proxy *proxy,const char *name) {
    struct ot_head *h=data;(void)proxy;
    if (!ot_name_valid(name) || h->name[0]) { h->client->invalid=1;return; }
    size_t n=strnlen(name,sizeof h->name);
    if (n>=sizeof h->name) { h->client->invalid=1;return; }
    memcpy(h->name,name,n+1);ot_dirty(h);
}
static void ot_head_description(void *data,struct wl_proxy *proxy,const char *description) {
    (void)data;(void)proxy;(void)description;
}
static void ot_head_physical(void *data,struct wl_proxy *proxy,int32_t w,int32_t h) {
    (void)data;(void)proxy;(void)w;(void)h;
}
static void ot_head_mode(void *data,struct wl_proxy *proxy,struct wl_proxy *mode) {
    struct ot_head *h=data;(void)proxy;ot_dirty(h);
    for (unsigned i=0;i<OT_MODES;i++) if (!h->modes[i].proxy) {
        struct ot_mode *m=&h->modes[i];memset(m,0,sizeof *m);
        m->head=h;m->proxy=mode;
        if (wl_proxy_add_listener(mode,mode_listener,m)) h->client->invalid=1;
        return;
    }
    h->client->invalid=1;wl_proxy_destroy(mode);
}
static void ot_head_enabled(void *data,struct wl_proxy *proxy,int32_t enabled) {
    struct ot_head *h=data;(void)proxy;h->enabled=!!enabled;h->fields|=1;ot_dirty(h);
    if (!enabled) { h->current=NULL;h->fields=1; }
}
static void ot_head_current(void *data,struct wl_proxy *proxy,struct wl_proxy *mode) {
    struct ot_head *h=data;(void)proxy;h->current=mode;ot_dirty(h);
}
static void ot_head_position(void *data,struct wl_proxy *proxy,int32_t x,int32_t y) {
    struct ot_head *h=data;(void)proxy;h->x=x;h->y=y;h->fields|=2;ot_dirty(h);
}
static void ot_head_transform(void *data,struct wl_proxy *proxy,int32_t transform) {
    struct ot_head *h=data;(void)proxy;h->transform=transform;h->fields|=4;ot_dirty(h);
}
static void ot_head_scale(void *data,struct wl_proxy *proxy,int32_t scale) {
    struct ot_head *h=data;(void)proxy;h->scale=scale;h->fields|=8;ot_dirty(h);
}
static void ot_head_finished(void *data,struct wl_proxy *proxy) {
    struct ot_head *h=data;ot_dirty(h);
    for (unsigned i=0;i<OT_MODES;i++) if (h->modes[i].proxy) {
        wl_proxy_destroy(h->modes[i].proxy);h->modes[i].proxy=NULL;
    }
    h->proxy=NULL;wl_proxy_destroy(proxy);
}
static void (*head_listener[])(void)={
    (void(*)(void))ot_head_name,(void(*)(void))ot_head_description,
    (void(*)(void))ot_head_physical,(void(*)(void))ot_head_mode,
    (void(*)(void))ot_head_enabled,(void(*)(void))ot_head_current,
    (void(*)(void))ot_head_position,(void(*)(void))ot_head_transform,
    (void(*)(void))ot_head_scale,(void(*)(void))ot_head_finished};
static void ot_manager_head(void *data,struct wl_proxy *proxy,struct wl_proxy *head) {
    struct ot_client *c=data;(void)proxy;c->dirty=1;
    for (unsigned i=0;i<OT_HEADS;i++) if (!c->heads[i].proxy) {
        struct ot_head *h=&c->heads[i];memset(h,0,sizeof *h);
        h->client=c;h->proxy=head;
        if (wl_proxy_add_listener(head,head_listener,h)) c->invalid=1;
        return;
    }
    c->invalid=1;wl_proxy_destroy(head);
}
static void ot_manager_done(void *data,struct wl_proxy *proxy,uint32_t serial) {
    struct ot_client *c=data;(void)proxy;
    c->serial=serial;c->generation++;c->dirty=0;
}
static void ot_manager_finished(void *data,struct wl_proxy *proxy) {
    struct ot_client *c=data;c->invalid=1;c->manager=NULL;wl_proxy_destroy(proxy);
}
static void (*manager_listener[])(void)={
    (void(*)(void))ot_manager_head,(void(*)(void))ot_manager_done,(void(*)(void))ot_manager_finished};
static void ot_output_geometry(void *data,struct wl_proxy *proxy,
    int32_t x,int32_t y,int32_t w,int32_t h,int32_t subpixel,
    const char *make,const char *model,int32_t transform) {
    (void)data;(void)proxy;(void)x;(void)y;(void)w;(void)h;
    (void)subpixel;(void)make;(void)model;(void)transform;
}
static void ot_output_mode(void *data,struct wl_proxy *proxy,
    uint32_t flags,int32_t w,int32_t h,int32_t refresh) {
    (void)data;(void)proxy;(void)flags;(void)w;(void)h;(void)refresh;
}
static void ot_output_done(void *data,struct wl_proxy *proxy) {
    struct ot_output *out=data;(void)proxy;out->done=1;
}
static void ot_output_scale(void *data,struct wl_proxy *proxy,int32_t scale) {
    (void)data;(void)proxy;(void)scale;
}
static void ot_output_name(void *data,struct wl_proxy *proxy,const char *name) {
    struct ot_output *out=data;(void)proxy;
    if (!ot_name_valid(name) || out->name[0]) { out->client->power_invalid=1;return; }
    size_t n=strnlen(name,sizeof out->name);
    if (n>=sizeof out->name) { out->client->power_invalid=1;return; }
    memcpy(out->name,name,n+1);
}
static void ot_output_description(void *data,struct wl_proxy *proxy,const char *description) {
    (void)data;(void)proxy;(void)description;
}
static void (*output_listener[])(void)={
    (void(*)(void))ot_output_geometry,(void(*)(void))ot_output_mode,
    (void(*)(void))ot_output_done,(void(*)(void))ot_output_scale,
    (void(*)(void))ot_output_name,(void(*)(void))ot_output_description};
static void ot_power_mode(void *data,struct wl_proxy *proxy,uint32_t mode) {
    struct ot_output *out=data;(void)proxy;
    if (mode>1) out->failed=1;
    else out->mode=(int)mode;
}
static void ot_power_failed(void *data,struct wl_proxy *proxy) {
    struct ot_output *out=data;(void)proxy;out->failed=1;
}
static void (*power_listener[])(void)={
    (void(*)(void))ot_power_mode,(void(*)(void))ot_power_failed};
static void ot_registry_global(void *data,struct wl_proxy *registry,
    uint32_t name,const char *interface,uint32_t version) {
    struct ot_client *c=data;
    if (!strcmp(interface,power_manager_if.name)) {
        if (c->power_manager || !version) { c->power_invalid=1;return; }
        c->power_manager_name=name;
        c->power_manager=wl_proxy_marshal_flags(registry,0,&power_manager_if,1,0,
                                              name,power_manager_if.name,1,NULL);
        if (!c->power_manager) c->power_invalid=1;
        return;
    }
    if (!strcmp(interface,"wl_output")) {
        if (version<4) return; /* No trustworthy connector identity. */
        for (int i=0;i<OT_HEADS;i++) if (!c->outputs[i].proxy) {
            struct ot_output *out=&c->outputs[i];
            /* A vanished selected output makes this attempt uncertain. Do
             * not reuse its slot while power acknowledgements are pending. */
            if (out->selected) continue;
            memset(out,0,sizeof *out);out->client=c;out->global=name;out->mode=-1;
            out->proxy=wl_proxy_marshal_flags(registry,0,&wl_output_interface,4,0,
                                              name,"wl_output",4,NULL);
            if (!out->proxy || wl_proxy_add_listener(out->proxy,output_listener,out))
                c->power_invalid=1;
            return;
        }
        c->power_invalid=1;return;
    }
    if (strcmp(interface,manager_if.name)) return;
    if (c->manager || !version) { c->invalid=1;return; }
    c->manager_name=name;
    c->manager=wl_proxy_marshal_flags(registry,0,&manager_if,1,0,name,manager_if.name,1,NULL);
    if (!c->manager || wl_proxy_add_listener(c->manager,manager_listener,c)) c->invalid=1;
}
static void ot_registry_remove(void *data,struct wl_proxy *registry,uint32_t name) {
    struct ot_client *c=data;(void)registry;
    if (c->manager && name==c->manager_name) c->invalid=1;
    if (c->power_manager && name==c->power_manager_name) {
        c->power_invalid=1;
        wl_proxy_marshal_flags(c->power_manager,1,NULL,1,1);
        c->power_manager=NULL;
    }
    for (int i=0;i<OT_HEADS;i++) {
        struct ot_output *out=&c->outputs[i];
        if (!out->proxy || out->global!=name) continue;
        if (out->selected) out->failed=1;
        if (out->power) {
            wl_proxy_marshal_flags(out->power,1,NULL,1,1);out->power=NULL;
        }
        wl_proxy_marshal_flags(out->proxy,0,NULL,4,1);out->proxy=NULL;
    }
}
static void (*registry_listener[])(void)={
    (void(*)(void))ot_registry_global,(void(*)(void))ot_registry_remove};
static void ot_success(void *data,struct wl_proxy *proxy) {
    struct ot_client *c=data;(void)proxy;c->ack=1;
}
static void ot_failure(void *data,struct wl_proxy *proxy) {
    struct ot_client *c=data;(void)proxy;c->ack=2;
}
static void ot_cancelled(void *data,struct wl_proxy *proxy) {
    struct ot_client *c=data;(void)proxy;c->ack=3;
}
static void (*config_listener[])(void)={
    (void(*)(void))ot_success,(void(*)(void))ot_failure,(void(*)(void))ot_cancelled};
static struct ot_client *ot_open(void) {
    struct ot_client *c=calloc(1,sizeof *c);
    if (!c) return NULL;
    c->dirty=1;
    c->display=wl_display_connect(NULL);
    if (!c->display) { free(c);return NULL; }
    c->registry=wl_proxy_marshal_flags((struct wl_proxy *)c->display,1,
                                     &wl_registry_interface,1,0,NULL);
    if (!c->registry || wl_proxy_add_listener(c->registry,registry_listener,c)) {
        if (c->registry) wl_proxy_destroy(c->registry);
        wl_display_disconnect(c->display);free(c);return NULL;
    }
    return c;
}
static void ot_barrier_done(void *data,struct wl_proxy *proxy,uint32_t serial) {
    struct ot_client *c=data;(void)serial;
    c->barrier_done=1;c->barrier=NULL;wl_proxy_destroy(proxy);
}
static void (*barrier_listener[])(void)={(void(*)(void))ot_barrier_done};
static int ot_barrier_start(struct ot_client *c) {
    if (c->invalid || c->barrier) return -1;
    c->barrier_done=0;
    c->barrier=wl_proxy_marshal_flags((struct wl_proxy *)c->display,0,
                                    &wl_callback_interface,1,0,NULL);
    if (!c->barrier || wl_proxy_add_listener(c->barrier,barrier_listener,c)) {
        c->invalid=1;return -1;
    }
    return 0;
}
static int ot_barrier_status(struct ot_client *c) {
    return c->invalid?-1:c->barrier_done;
}
static void ot_close(struct ot_client *c) {
    if (!c) return;
    /* Local proxy disposal only: an uncertain transaction must never
     * generate another protocol request while its connection is closed. */
    for (int i=0;i<OT_HEADS;i++) {
        if (c->configured[i]) wl_proxy_destroy(c->configured[i]);
        if (c->outputs[i].power) wl_proxy_destroy(c->outputs[i].power);
        if (c->outputs[i].proxy) wl_proxy_destroy(c->outputs[i].proxy);
        for (int j=0;j<OT_MODES;j++)
            if (c->heads[i].modes[j].proxy) wl_proxy_destroy(c->heads[i].modes[j].proxy);
        if (c->heads[i].proxy) wl_proxy_destroy(c->heads[i].proxy);
    }
    if (c->config) wl_proxy_destroy(c->config);
    if (c->barrier) wl_proxy_destroy(c->barrier);
    if (c->power_manager) wl_proxy_destroy(c->power_manager);
    if (c->manager) wl_proxy_destroy(c->manager);
    if (c->registry) wl_proxy_destroy(c->registry);
    wl_display_disconnect(c->display);
    free(c);
}
static int64_t ot_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
/* Standard prepare/read/cancel sequence. Never call blocking roundtrip or
 * dispatch; the caller owns its signal and DRM descriptors. Every return
 * balances prepare_read, and the same absolute deadline covers EAGAIN. */
static int ot_wait(struct ot_client *c,int signal_fd,int drm_fd,int timeout) {
    int64_t start=ot_now(),deadline=timeout<0?0:start+timeout;
    if (start<0 || c->invalid) return -1;
    for (;;) {
        int dispatched=wl_display_dispatch_pending(c->display);
        if (dispatched<0 || c->invalid) return -1;
        if (dispatched>0) {
            /* Dispatching a queued Wayland batch must not starve shutdown
             * or DRM events while a compositor continuously sends updates. */
            struct pollfd ext[2]={{signal_fd,POLLIN,0},{drm_fd,POLLIN,0}};
            int rc=poll(ext,2,0);
            if (rc<0 && errno!=EINTR) return -1;
            if (ext[0].revents&(POLLERR|POLLHUP|POLLNVAL) ||
                ext[1].revents&(POLLHUP|POLLNVAL)) return -1;
            return 1|(ext[0].revents?2:0)|(ext[1].revents?4:0);
        }
        if (wl_display_prepare_read(c->display)) {
            if (errno!=EAGAIN) return -1;
            continue;
        }
        int flushed=wl_display_flush(c->display);
        if (flushed<0 && errno!=EAGAIN) { wl_display_cancel_read(c->display);return -1; }
        int64_t now=ot_now();
        if (now<0) { wl_display_cancel_read(c->display);return -1; }
        int left=timeout<0?-1:deadline<=now?0:(int)(deadline-now);
        struct pollfd fds[3]={{wl_display_get_fd(c->display),POLLIN|(flushed<0?POLLOUT:0),0},
                             {signal_fd,POLLIN,0},{drm_fd,POLLIN,0}};
        int rc=poll(fds,3,left);
        if (rc<=0) {
            wl_display_cancel_read(c->display);
            if (rc<0 && errno==EINTR && (timeout<0 || ot_now()<deadline)) continue;
            return rc<0?-1:0;
        }
        if (fds[0].revents&(POLLERR|POLLHUP|POLLNVAL) ||
            fds[1].revents&(POLLERR|POLLHUP|POLLNVAL) ||
            fds[2].revents&(POLLHUP|POLLNVAL)) {
            wl_display_cancel_read(c->display);return -1;
        }
        int result=(fds[1].revents?2:0)|(fds[2].revents?4:0);
        if (fds[0].revents&POLLIN) {
            if (wl_display_read_events(c->display)<0 ||
                wl_display_dispatch_pending(c->display)<0 || c->invalid) return -1;
            result|=1;
        } else wl_display_cancel_read(c->display);
        if (result) return result;
        if (timeout>=0 && ot_now()>=deadline) return 0;
    }
}
static uint64_t ot_generation(struct ot_client *c) {
    return c && !c->invalid && !c->dirty ? c->generation:0;
}
/* Select exactly the currently enabled heads. A disabled output is not
 * implicitly powered on, and duplicate wl_output names are never guessed.
 * Return 0 while the inventory is incomplete, -1 if unsafe, or target count. */
static int ot_power_targets(struct ot_client *c,int *slots) {
    if (c->invalid || c->power_invalid || c->power_active || c->config) return -1;
    if (!ot_generation(c) || !c->power_manager) return 0;
    int count=0;
    unsigned char seen[OT_HEADS]={0};
    for (int i=0;i<OT_HEADS;i++) {
        struct ot_head *head=&c->heads[i];
        if (!head->proxy || !head->enabled) continue;
        if (!ot_name_valid(head->name) || !(head->fields&1)) return -1;
        int found=-1;
        for (int j=0;j<OT_HEADS;j++) {
            struct ot_output *out=&c->outputs[j];
            if (!out->proxy || !out->done || !out->name[0]) continue;
            if (strcmp(head->name,out->name)) continue;
            if (found>=0) return -1;
            found=j;
        }
        if (found<0) return 0;
        if (seen[found]++) return -1;
        slots[count++]=found;
    }
    return count?count:-1;
}
static int ot_power_begin(struct ot_client *c,uint64_t generation,int on) {
    if (on<0 || on>1 || !generation || generation!=ot_generation(c)) return -1;
    int slots[OT_HEADS],count=ot_power_targets(c,slots);
    if (count<=0) return count;
    c->power_active=1;c->power_requested=0;c->power_target=on;
    for (int i=0;i<count;i++) {
        struct ot_output *out=&c->outputs[slots[i]];
        out->selected=1;out->mode=-1;out->failed=0;
        out->power=wl_proxy_marshal_flags(c->power_manager,0,&power_if,1,0,NULL,out->proxy);
        if (!out->power || wl_proxy_add_listener(out->power,power_listener,out)) {
            c->power_invalid=1;return -1;
        }
    }
    return 1;
}
static int ot_power_ready(struct ot_client *c) {
    if (!c->power_active || c->power_invalid || c->invalid) return -1;
    int pending=0;
    for (int i=0;i<OT_HEADS;i++) if (c->outputs[i].selected) {
        struct ot_output *out=&c->outputs[i];
        if (out->failed || !out->proxy || !out->power) return -1;
        if (out->mode<0) pending=1;
    }
    return pending?0:1;
}
static int ot_power_submit(struct ot_client *c,uint64_t generation) {
    if (c->power_requested || ot_power_ready(c)!=1 ||
        !generation || generation!=ot_generation(c)) return -1;
    c->power_requested=1;
    for (int i=0;i<OT_HEADS;i++) if (c->outputs[i].selected) {
        struct ot_output *out=&c->outputs[i];
        if (out->mode!=c->power_target)
            wl_proxy_marshal_flags(out->power,0,NULL,1,0,(uint32_t)c->power_target);
    }
    return 1;
}
static int ot_power_result(struct ot_client *c) {
    int ready=ot_power_ready(c);
    if (ready!=1) return ready;
    if (!c->power_requested) return 0;
    for (int i=0;i<OT_HEADS;i++) if (c->outputs[i].selected &&
        c->outputs[i].mode!=c->power_target) return 0;
    return 1;
}
static int ot_power_finish(struct ot_client *c) {
    if (!c->power_active || c->invalid) return -1;
    for (int i=0;i<OT_HEADS;i++) {
        struct ot_output *out=&c->outputs[i];
        if (out->power) {
            wl_proxy_marshal_flags(out->power,1,NULL,1,1);out->power=NULL;
        }
        out->selected=0;out->failed=0;out->mode=-1;
    }
    c->power_active=0;c->power_requested=0;
    int rc=wl_display_flush(c->display);
    return rc<0&&errno!=EAGAIN?-1:0;
}
static int ot_view_head(struct ot_client *c,int i,struct ot_view *out) {
    if (!ot_generation(c) || i<0 || i>=OT_HEADS) return -1;
    struct ot_head *h=&c->heads[i];
    if (!h->proxy) return 0;
    if (!ot_name_valid(h->name) || !(h->fields&1)) return -1;
    size_t nlen=strnlen(h->name,sizeof out->name);
    if (nlen>=sizeof out->name) return -1;
    memset(out,0,sizeof *out);memcpy(out->name,h->name,nlen+1);
    out->slot=i;out->enabled=h->enabled;out->current=-1;
    if (h->enabled) {
        if (h->fields!=15 || h->scale<=0 || h->scale>2048 ||
            h->transform<0 || h->transform>7) return -1;
        out->x=h->x;out->y=h->y;out->transform=h->transform;out->scale=h->scale;
    }
    for (int j=0;j<OT_MODES;j++) if (h->modes[j].proxy) {
        struct ot_mode *m=&h->modes[j];
        if (m->width<1 || m->width>99999 || m->height<1 || m->height>99999 || m->mhz<1)
            return -1;
        out->mode_count++;
        if (m->proxy==h->current) out->current=j;
    }
    if (h->enabled && out->current<0) return -1;
    return 1;
}
static int ot_view_mode(struct ot_client *c,int i,int j,struct ot_mode_view *out) {
    if (!ot_generation(c)||i<0||i>=OT_HEADS||j<0||j>=OT_MODES) return -1;
    struct ot_mode *m=&c->heads[i].modes[j];
    if (!c->heads[i].proxy || !m->proxy) return 0;
    *out=(struct ot_mode_view){j,m->width,m->height,m->mhz,m->preferred};return 1;
}
/* Validate the complete plan before creating any compositor configuration.
 * A slot is a connection-local capability, meaningful only at its generation.
 * Result: -1 stale/invalid, 0 exact no-op, 1 one request submitted. */
static int ot_validate(struct ot_client *c,uint64_t generation,const struct ot_desired *rows,int count) {
    if (!generation || generation!=ot_generation(c) || c->config ||
        count<1||count>OT_HEADS || c->power_active) return -1;
    unsigned char seen[OT_HEADS]={0};int active=0,changed=0,total=0;
    for (int i=0;i<OT_HEADS;i++) total+=!!c->heads[i].proxy;
    if (total!=count) return -1;
    for (int i=0;i<count;i++) {
        const struct ot_desired *r=&rows[i];
        if (r->slot<0||r->slot>=OT_HEADS||seen[r->slot]++||
            r->enabled<0||r->enabled>1) return -1;
        struct ot_head *h=&c->heads[r->slot];struct ot_view view;
        if (ot_view_head(c,r->slot,&view)!=1) return -1;
        if (r->enabled) {
            active++;
            if (r->mode<0||r->mode>=OT_MODES||!h->modes[r->mode].proxy||
                r->transform<0||r->transform>7||r->scale<1||r->scale>2048)
                return -1;
            if (!h->enabled||view.current!=r->mode||h->x!=r->x||h->y!=r->y||
                h->transform!=r->transform||h->scale!=r->scale) changed=1;
        } else if (h->enabled) changed=1;
    }
    return !active?-1:changed;
}
static int ot_submit(struct ot_client *c,uint64_t generation,const struct ot_desired *rows,int count,int test_only) {
    if (test_only!=0 && test_only!=1) return -1;
    int valid=ot_validate(c,generation,rows,count);
    if (valid<=0) return valid;
    c->ack=0;
    c->config=wl_proxy_marshal_flags(c->manager,0,&config_if,1,0,NULL,c->serial);
    if (!c->config || wl_proxy_add_listener(c->config,config_listener,c)) goto fail;
    for (int i=0;i<count;i++) {
        const struct ot_desired *r=&rows[i];struct ot_head *h=&c->heads[r->slot];
        if (!r->enabled) { wl_proxy_marshal_flags(c->config,1,NULL,1,0,h->proxy);continue; }
        struct wl_proxy *target=wl_proxy_marshal_flags(c->config,0,&config_head_if,1,0,NULL,h->proxy);
        if (!target) goto fail;
        c->configured[i]=target;
        if (!h->enabled || h->current!=h->modes[r->mode].proxy)
            wl_proxy_marshal_flags(target,0,NULL,1,0,h->modes[r->mode].proxy);
        if (!h->enabled||h->x!=r->x||h->y!=r->y) wl_proxy_marshal_flags(target,2,NULL,1,0,r->x,r->y);
        if (!h->enabled||h->transform!=r->transform) wl_proxy_marshal_flags(target,3,NULL,1,0,r->transform);
        if (!h->enabled||h->scale!=r->scale) wl_proxy_marshal_flags(target,4,NULL,1,0,r->scale);
    }
    /* A test and an apply are distinct one-shot protocol objects. */
    wl_proxy_marshal_flags(c->config,test_only?3:2,NULL,1,0);
    return 1;
fail:
    c->invalid=1;return -1; /* Disconnect; never submit a partially built plan. */
}
/* Keep the public Nim object independent of this translation unit's
 * private C struct tags. The exact seven signed 32-bit fields are copied. */
static int ot_submit_rows(struct ot_client *c,uint64_t generation,const void *data,int count,int test_only) {
    _Static_assert(sizeof(struct ot_desired)==7*sizeof(int32_t),"output row layout");
    if (!data || count<1 || count>OT_HEADS) return -1;
    struct ot_desired rows[OT_HEADS];
    memcpy(rows,data,(size_t)count*sizeof rows[0]);
    return ot_submit(c,generation,rows,count,test_only);
}
static int ot_ack(struct ot_client *c) { return c->invalid?-1:c->ack; }
static int ot_finish(struct ot_client *c) {
    if (!c->config || c->ack<1 || c->ack>3 || c->invalid) return -1;
    for (int i=0;i<OT_HEADS;i++) if (c->configured[i]) {
        wl_proxy_destroy(c->configured[i]);c->configured[i]=NULL;
    }
    wl_proxy_marshal_flags(c->config,4,NULL,1,1);
    c->config=NULL;
    int rc=wl_display_flush(c->display);
    return rc<0&&errno!=EAGAIN?-1:0;
}
/* Fixture checks the same preflight used before any wire request. It creates
 * no Wayland connection, device, filesystem entry or child process. */
static int ot_selftest(void) {
    struct ot_client *c=calloc(1,sizeof *c);
    if (!c) return 1;
    c->generation=1;
    struct ot_head *h=&c->heads[0];
    h->proxy=(struct wl_proxy *)(uintptr_t)1;h->enabled=1;h->fields=15;
    h->scale=256;memcpy(h->name,"eDP-1",6);
    h->current=h->modes[0].proxy=(struct wl_proxy *)(uintptr_t)2;
    h->modes[0].width=1920;h->modes[0].height=1080;h->modes[0].mhz=60000;
    struct ot_desired row={0,1,0,0,0,0,256};
    int bad=ot_validate(c,1,&row,1)!=0 || ot_validate(c,2,&row,1)!=-1;
    row.x=100;bad|=ot_validate(c,1,&row,1)!=1;
    row.enabled=0;bad|=ot_validate(c,1,&row,1)!=-1;
    row.enabled=1;row.mode=1;bad|=ot_validate(c,1,&row,1)!=-1;
    row.mode=0;c->dirty=1;bad|=ot_validate(c,1,&row,1)!=-1;
    /* Synthetic power admission: no libwayland calls on fake proxies. */
    c->dirty=0;c->power_manager=(struct wl_proxy *)(uintptr_t)3;
    c->outputs[0].proxy=(struct wl_proxy *)(uintptr_t)4;
    memcpy(c->outputs[0].name,"eDP-1",6);c->outputs[0].done=1;
    int slots[OT_HEADS];
    bad|=ot_power_targets(c,slots)!=1 || slots[0]!=0;
    c->outputs[1]=c->outputs[0];
    bad|=ot_power_targets(c,slots)!=-1;
    memset(&c->outputs[1],0,sizeof c->outputs[1]);
    c->power_active=1;c->outputs[0].selected=1;
    c->outputs[0].power=(struct wl_proxy *)(uintptr_t)5;
    c->outputs[0].mode=-1;
    bad|=ot_power_ready(c)!=0;
    c->outputs[0].mode=1;c->power_requested=1;c->power_target=0;
    bad|=ot_power_result(c)!=0;
    c->outputs[0].mode=0;
    bad|=ot_power_result(c)!=1;
    c->outputs[0].failed=1;
    bad|=ot_power_result(c)!=-1;
    free(c);return bad?1:0;
}
""".}

type
  Client* = distinct pointer
  HeadView {.bycopy, importc: "struct ot_view", nodecl.} = object
    name: array[257,char]
    slot,enabled,x,y,transform,scale,current,mode_count: int32
  ModeView {.bycopy, importc: "struct ot_mode_view", nodecl.} = object
    slot,width,height,mhz,preferred: int32
  DesiredHead* {.bycopy.} = object
    slot*,enabled*,mode*,x*,y*,transform*,scale*: int32
  Mode* = object
    slot*,width*,height*,mhz*: int
    preferred*: bool
  Head* = object
    name*: string
    slot*,current*,x*,y*,transform*,scale*: int
    enabled*: bool
    modes*: seq[Mode]
  Snapshot* = object
    generation*: uint64
    heads*: seq[Head]
  Acknowledgement* = enum pending, succeeded, rejected, cancelled, connectionLost

proc connectRaw(): Client {.importc:"ot_open",nodecl.}
proc closeRaw(c:Client) {.importc:"ot_close",nodecl.}
proc close*(c:Client) = closeRaw(c)
proc waitEventsRaw(c:Client; signalFd,drmFd,timeout:cint):cint {.importc:"ot_wait",nodecl.}
proc waitEvents*(c:Client; signalFd,drmFd,timeout:cint):cint = waitEventsRaw(c,signalFd,drmFd,timeout)
proc generationRaw(c:Client):uint64 {.importc:"ot_generation",nodecl.}
proc generation*(c:Client):uint64 = generationRaw(c)
proc headRaw(c:Client;i:cint;outp:ptr HeadView):cint {.importc:"ot_view_head",nodecl.}
proc modeRaw(c:Client;i,j:cint;outp:ptr ModeView):cint {.importc:"ot_view_mode",nodecl.}
proc submitRaw(c:Client;gen:uint64;rows:pointer;count,testOnly:cint):cint {.importc:"ot_submit_rows",nodecl.}
static: doAssert sizeof(DesiredHead) == 7 * sizeof(int32)
proc ackRaw(c:Client):cint {.importc:"ot_ack",nodecl.}
proc finishRaw(c:Client):cint {.importc:"ot_finish",nodecl.}
proc finish*(c:Client):cint = finishRaw(c)
proc transportSelfTestRaw():cint {.importc:"ot_selftest",nodecl.}
proc transportSelfTest*():cint = transportSelfTestRaw()
proc preparePowerRaw(c:Client;generation:uint64;on:cint):cint {.importc:"ot_power_begin",nodecl.}
proc preparePower*(c:Client;generation:uint64;on:bool):int =
  int(preparePowerRaw(c,generation,(if on: 1.cint else: 0.cint)))
proc powerReadyRaw(c:Client):cint {.importc:"ot_power_ready",nodecl.}
proc powerReady*(c:Client):cint = powerReadyRaw(c)
proc submitPowerRaw(c:Client;generation:uint64):cint {.importc:"ot_power_submit",nodecl.}
proc submitPower*(c:Client;generation:uint64):cint = submitPowerRaw(c,generation)
proc powerResultRaw(c:Client):cint {.importc:"ot_power_result",nodecl.}
proc powerResult*(c:Client):cint = powerResultRaw(c)
proc finishPowerRaw(c:Client):cint {.importc:"ot_power_finish",nodecl.}
proc finishPower*(c:Client):cint = finishPowerRaw(c)
proc startBarrierRaw(c:Client):cint {.importc:"ot_barrier_start",nodecl.}
proc startBarrier*(c:Client):cint = startBarrierRaw(c)
proc barrierStatusRaw(c:Client):cint {.importc:"ot_barrier_status",nodecl.}
proc barrierStatus*(c:Client):cint = barrierStatusRaw(c)

proc connect*(): Client =
  # Never inherit an arbitrary WAYLAND_SOCKET descriptor. The session owner
  # must supply its verified runtime directory and direct display basename.
  if existsEnv("WAYLAND_SOCKET"): raise newException(ValueError,"inherited Wayland socket rejected")
  let display=getEnv("WAYLAND_DISPLAY")
  if not display.startsWith("wayland-") or display.len notin 9..32:
    raise newException(ValueError,"invalid Wayland display")
  for ch in display[8..^1]:
    if ch notin {'0'..'9'}: raise newException(ValueError,"invalid Wayland display")
  let runtime=getEnv("XDG_RUNTIME_DIR")
  if runtime!="__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid():
    raise newException(ValueError,"invalid Wayland runtime identity")
  var metadata:Stat
  if lstat((runtime / display).cstring,metadata)!=0 or
      not S_ISSOCK(metadata.st_mode) or metadata.st_uid!=getuid():
    raise newException(IOError,"Wayland socket unavailable or unsafe")
  result=connectRaw()
  if cast[pointer](result)==nil: raise newException(IOError,"Wayland connection unavailable")

proc snapshot*(c:Client):Snapshot =
  result.generation=c.generation()
  if result.generation==0: raise newException(ValueError,"incomplete output generation")
  var names=initHashSet[string]()
  for i in 0..<64:
    var raw:HeadView
    let rc=headRaw(c,cint(i),addr raw)
    if rc<0: raise newException(ValueError,"incomplete output head")
    if rc==0: continue
    let name = $cast[cstring](addr raw.name[0])
    if name in names: raise newException(ValueError,"duplicate output head")
    names.incl(name)
    var head=Head(name:name,slot:int(raw.slot),enabled:raw.enabled==1,
                  current:int(raw.current),x:int(raw.x),y:int(raw.y),
                  transform:int(raw.transform),scale:int(raw.scale))
    for j in 0..<512:
      var mode:ModeView
      let status=modeRaw(c,cint(i),cint(j),addr mode)
      if status<0: raise newException(ValueError,"incomplete output mode")
      if status==1:
        head.modes.add(Mode(slot:int(mode.slot),width:int(mode.width),
          height:int(mode.height),mhz:int(mode.mhz),preferred:mode.preferred==1))
    if head.modes.len!=int(raw.mode_count): raise newException(ValueError,"output inventory changed")
    result.heads.add(head)

proc submit*(c:Client; generation:uint64; rows:seq[DesiredHead]; testOnly=false):int =
  if rows.len notin 1..64: return -1
  int(submitRaw(c,generation,cast[pointer](unsafeAddr rows[0]),cint(rows.len),(if testOnly: 1.cint else: 0.cint)))

proc acknowledgement*(c:Client):Acknowledgement =
  case ackRaw(c)
  of 0: pending
  of 1: succeeded
  of 2: rejected
  of 3: cancelled
  else: connectionLost

when isMainModule:
  # Source-stage contract fixture only. No alternative production entrypoint
  # or competing output writer is installed from this module.
  if commandLineParams() == @["--installer-self-test"]: quit(transportSelfTest())
  quit(64)
