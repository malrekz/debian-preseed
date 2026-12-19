/* Native GIO adapter confined to the desktop notification role.
 * No shell, subprocess, arbitrary D-Bus method, autoactivation or retry.
 * Notify acceptance is not evidence that the user saw the notification. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "desktop_notify.h"
#include <gio/gio.h>
#include <glib-unix.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NOTIFY_NAME "org.freedesktop.Notifications"
#define NOTIFY_PATH "/org/freedesktop/Notifications"
#define MAKO_PATH "/fr/emersion/Mako"
#define MAKO_IFACE "fr.emersion.Mako"
#define BUS "org.freedesktop.DBus"
#define BUS_PATH "/org/freedesktop/DBus"
struct notifier {
    GDBusConnection *bus;
    char *peer;
    guint32 uid;
    int used;
};

static int remaining(int64_t deadline) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    int64_t now = (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
    if (deadline <= now) return 0;
    int64_t left = deadline-now;
    return (int)(left > 4000 ? 4000 : left);
}
static GVariant *call(struct notifier *n, const char *peer, const char *path,
                      const char *iface, const char *method, GVariant *args,
                      const GVariantType *type, int64_t deadline) {
    if (args) g_variant_ref_sink(args);
    int wait = remaining(deadline);
    GVariant *result = NULL;
    if (wait && n && n->bus && !g_dbus_connection_is_closed(n->bus))
        result = g_dbus_connection_call_sync(n->bus,peer,path,iface,method,args,type,
                    G_DBUS_CALL_FLAGS_NO_AUTO_START,wait,NULL,NULL);
    if (args) g_variant_unref(args);
    return result;
}

void *lc_notify_open(const char *runtime, uint32_t uid) {
    /* The parent derives this root from the verified desktop account.
     * Independently reject traversal, aliases and foreign runtime sockets. */
    if (!runtime || runtime[0]!='/' || !uid || getuid()!=uid || geteuid()!=uid ||
        strlen(runtime)>4090 || strpbrk(runtime,",;=\r\n")) return NULL;
    char resolved[PATH_MAX];
    struct stat s;
    if (!realpath(runtime,resolved) || strcmp(runtime,resolved) ||
        lstat(runtime,&s) || !S_ISDIR(s.st_mode) || s.st_uid!=uid ||
        (s.st_mode&07777)!=0700) return NULL;
    char *path = g_strconcat(runtime,"/bus",NULL);
    if (lstat(path,&s) || !S_ISSOCK(s.st_mode) || s.st_uid!=uid) {
        g_free(path); return NULL;
    }
    char *escaped = g_dbus_address_escape_value(path);
    char *address = g_strconcat("unix:path=",escaped,NULL);
    g_free(path); g_free(escaped);
    struct notifier *n = g_new0(struct notifier,1);
    n->uid = uid;
    /* The parent owns a hard deadline even if connection authentication
     * stalls. Do not autolaunch a bus or read DBUS_SESSION_BUS_ADDRESS. */
    n->bus = g_dbus_connection_new_for_address_sync(address,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,NULL,NULL,NULL);
    g_free(address);
    if (!n->bus) { g_free(n); return NULL; }
    g_dbus_connection_set_exit_on_close(n->bus,FALSE);
    return n;
}
void lc_notify_close(void *handle) {
    struct notifier *n = handle;
    if (!n) return;
    g_clear_object(&n->bus);
    g_free(n->peer);
    g_free(n);
}
static char *owner(struct notifier *n, int64_t deadline) {
    GVariant *reply = call(n,BUS,BUS_PATH,BUS,"GetNameOwner",
        g_variant_new("(s)",NOTIFY_NAME),G_VARIANT_TYPE("(s)"),deadline);
    if (!reply) return NULL;
    const char *value = NULL;
    g_variant_get(reply,"(&s)",&value);
    char *name = value && g_dbus_is_unique_name(value) && strlen(value)<=255 ?
                 g_strdup(value) : NULL;
    g_variant_unref(reply);
    if (!name) return NULL;
    reply = call(n,BUS,BUS_PATH,BUS,"GetConnectionUnixUser",
        g_variant_new("(s)",name),G_VARIANT_TYPE("(u)"),deadline);
    guint32 uid = 0;
    if (reply) {
        g_variant_get(reply,"(u)",&uid);
        g_variant_unref(reply);
    }
    if (!reply || uid!=n->uid) { g_free(name); return NULL; }
    return name;
}

int lc_notify_readiness(void *handle, int64_t deadline) {
    struct notifier *n = handle;
    if (!n || n->used) return 1;
    char *peer = owner(n,deadline);
    if (!peer) return 1;
    if (n->peer && strcmp(n->peer,peer)) { g_free(peer); return 1; }
    if (!n->peer) n->peer = peer; else g_free(peer);
    GVariant *reply = call(n,n->peer,MAKO_PATH,MAKO_IFACE,"ListModes",NULL,
                           G_VARIANT_TYPE("(as)"),deadline);
    if (!reply) return 3;
    GVariant *modes = g_variant_get_child_value(reply,0);
    int status = 0;
    if (g_variant_n_children(modes)>128 || g_variant_get_size(modes)>16384)
        status = 3;
    else {
        GVariantIter iter;
        const char *mode;
        g_variant_iter_init(&iter,modes);
        while (g_variant_iter_next(&iter,"&s",&mode))
            if (!strcmp(mode,"do-not-disturb")) status = 2;
    }
    g_variant_unref(modes);
    g_variant_unref(reply);
    return status;
}
int lc_notify_once(void *handle, const char *title, const char *body,
                   const char *urgency, int allow_dnd, int64_t deadline) {
    struct notifier *n = handle;
    if (!n || n->used || !title || !body || !urgency ||
        !*title || strlen(title)>512 || strlen(body)>8192 ||
        !g_utf8_validate(title,-1,NULL) || !g_utf8_validate(body,-1,NULL)) return 1;
    guchar level;
    if (!strcmp(urgency,"low")) level=0;
    else if (!strcmp(urgency,"normal")) level=1;
    else if (!strcmp(urgency,"critical")) level=2;
    else return 1;
    int readiness = lc_notify_readiness(n,deadline);
    n->used = 1; /* No second attempt with this handle, even after refusal. */
    if (readiness==1 || (readiness!=0 && !allow_dnd) || !remaining(deadline))
        return 1;
    /* Body is untrusted plain text. Escape markup; no actions or URLs are
     * installed by the adapter. Use the fixed existing reminder identity. */
    char *escaped = g_markup_escape_text(*body ? body : "Local reminder",-1);
    GVariantBuilder hints;
    g_variant_builder_init(&hints,G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&hints,"{sv}","urgency",g_variant_new_byte(level));
    GVariant *args = g_variant_new("(susss@as@a{sv}i)",
        "Labwc Reminders",0u,"",title,escaped,
        g_variant_new_strv(NULL,0),g_variant_builder_end(&hints),-1);
    g_free(escaped);
    /* Any failure after entering the call boundary is unknown, even if a
     * remote error or timeout might appear to imply no visible effect. */
    GVariant *reply = call(n,n->peer,NOTIFY_PATH,NOTIFY_NAME,"Notify",
                           args,G_VARIANT_TYPE("(u)"),deadline);
    if (!reply) return 2;
    guint32 id = 0;
    g_variant_get(reply,"(u)",&id);
    g_variant_unref(reply);
    return id ? 0 : 2;
}


/* Private watcher. Only the exact existing Mako Modes property and name
 * ownership change can cause a wake. No arbitrary D-Bus input is forwarded.
 * An event is a hint, not a readiness assertion or effect authorization. */
static int modes_changed(GVariant *p) {
    if (!p || !g_variant_is_of_type(p,G_VARIANT_TYPE("(sa{sv}as)")) ||
        g_variant_get_size(p)>65536) return 0;
    const char *iface=NULL;
    GVariant *changed=NULL,*invalidated=NULL;
    g_variant_get(p,"(&s@a{sv}@as)",&iface,&changed,&invalidated);
    int matched=0;
    if (!strcmp(iface,MAKO_IFACE) && g_variant_n_children(changed)<=256 &&
        g_variant_n_children(invalidated)<=256) {
        GVariant *value=g_variant_lookup_value(changed,"Modes",NULL);
        if (value) { matched=1; g_variant_unref(value); }
        GVariantIter iter;
        const char *key;
        g_variant_iter_init(&iter,invalidated);
        while (!matched && g_variant_iter_next(&iter,"&s",&key))
            if (!strcmp(key,"Modes")) matched=1;
    }
    g_variant_unref(changed);
    g_variant_unref(invalidated);
    return matched;
}
struct watch {
    GMainLoop *loop;
    int result;
    int finished;
};
static void finish_watch(struct watch *w,int result) {
    if (w->finished) return;
    w->finished=1; w->result=result;
    g_main_loop_quit(w->loop);
}
static void watch_signal(GDBusConnection *bus,const char *sender,const char *path,
                         const char *iface,const char *member,GVariant *parameters,
                         gpointer data) {
    (void)bus; (void)sender; (void)path;
    struct watch *w=data;
    if (!strcmp(iface,BUS) && !strcmp(member,"NameOwnerChanged")) {
        if (!g_variant_is_of_type(parameters,G_VARIANT_TYPE("(sss)")) ||
            g_variant_get_size(parameters)>4096) return;
        const char *name,*old,*next;
        g_variant_get(parameters,"(&s&s&s)",&name,&old,&next);
        if (!strcmp(name,NOTIFY_NAME) && strcmp(old,next))
            finish_watch(w,0);
    } else if (!strcmp(iface,"org.freedesktop.DBus.Properties") &&
               !strcmp(member,"PropertiesChanged") && modes_changed(parameters))
        finish_watch(w,0);
}
static gboolean watch_timeout(gpointer data) {
    finish_watch(data,2); return G_SOURCE_REMOVE;
}
static gboolean watch_parent(gint fd,GIOCondition condition,gpointer data) {
    (void)fd; (void)condition;
    finish_watch(data,2); return G_SOURCE_REMOVE;
}
int lc_notify_watch(const char *runtime,uint32_t uid,int parent_fd,int64_t deadline) {
    if (parent_fd<3) return 1;
    GMainContext *context=g_main_context_new();
    if (!context) return 1;
    g_main_context_push_thread_default(context);
    struct notifier *n=lc_notify_open(runtime,uid);
    struct watch w={0};
    w.result=1;
    guint owner_id=0,modes_id=0;
    GSource *timeout=NULL,*parent=NULL;
    if (!n) goto done;
    w.loop=g_main_loop_new(context,FALSE);
    if (!w.loop) goto done;
    owner_id=g_dbus_connection_signal_subscribe(n->bus,BUS,BUS,"NameOwnerChanged",
        BUS_PATH,NOTIFY_NAME,G_DBUS_SIGNAL_FLAGS_NONE,watch_signal,&w,NULL);
    modes_id=g_dbus_connection_signal_subscribe(n->bus,NOTIFY_NAME,
        "org.freedesktop.DBus.Properties","PropertiesChanged",MAKO_PATH,MAKO_IFACE,
        G_DBUS_SIGNAL_FLAGS_NONE,watch_signal,&w,NULL);
    if (!owner_id || !modes_id) goto done;
    /* Bound both normal idle watch and parent loss. The parent also owns
     * an independent watchdog for a stuck authentication/connection. */
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) goto done;
    int64_t now=(int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
    int64_t left=deadline-now;
    if (left<=0) { w.result=2; goto done; }
    timeout=g_timeout_source_new((guint)(left>30000 ? 30000 : left));
    parent=g_unix_fd_source_new(parent_fd,G_IO_IN|G_IO_HUP|G_IO_ERR|G_IO_NVAL);
    if (!timeout || !parent) goto done;
    g_source_set_callback(timeout,watch_timeout,&w,NULL);
    g_source_set_callback(parent,G_SOURCE_FUNC(watch_parent),&w,NULL);
    if (!g_source_attach(timeout,context) || !g_source_attach(parent,context)) goto done;
    if (!g_dbus_connection_is_closed(n->bus)) g_main_loop_run(w.loop);
done:
    if (timeout) { g_source_destroy(timeout); g_source_unref(timeout); }
    if (parent) { g_source_destroy(parent); g_source_unref(parent); }
    if (owner_id) g_dbus_connection_signal_unsubscribe(n->bus,owner_id);
    if (modes_id) g_dbus_connection_signal_unsubscribe(n->bus,modes_id);
    lc_notify_close(n);
    if (w.loop) g_main_loop_unref(w.loop);
    g_main_context_pop_thread_default(context);
    g_main_context_unref(context);
    return w.result;
}
int lc_notify_watch_fixture(void) {
    const char *keys[]={"Modes",NULL};
    GVariant *p=g_variant_ref_sink(g_variant_new("(s@a{sv}@as)",MAKO_IFACE,
        g_variant_new_array(G_VARIANT_TYPE("{sv}"),NULL,0),g_variant_new_strv(keys,-1)));
    int good=modes_changed(p);
    g_variant_unref(p);
    const char *other[]={"Unrelated",NULL};
    p=g_variant_ref_sink(g_variant_new("(s@a{sv}@as)",MAKO_IFACE,
        g_variant_new_array(G_VARIANT_TYPE("{sv}"),NULL,0),g_variant_new_strv(other,-1)));
    good=good && !modes_changed(p);
    g_variant_unref(p);
    p=g_variant_ref_sink(g_variant_new("(s@a{sv}@as)","foreign.interface",
        g_variant_new_array(G_VARIANT_TYPE("{sv}"),NULL,0),g_variant_new_strv(keys,-1)));
    good=good && !modes_changed(p);
    g_variant_unref(p);
    p=g_variant_ref_sink(g_variant_new("(s)","Modes"));
    good=good && !modes_changed(p);
    g_variant_unref(p);
    return good;
}
