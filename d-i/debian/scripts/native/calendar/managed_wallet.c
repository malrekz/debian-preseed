/* Verified KWallet Secret Service read. The separate parent watchdog owns
 * the hard deadline for libsecret's synchronous operations. No prompt,
 * enrollment, store, delete, arbitrary schema or fallback provider. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "managed_wallet.h"
#include <gio/gio.h>
#include <libsecret/secret.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BUS "org.freedesktop.DBus"
#define BUS_PATH "/org/freedesktop/DBus"
#define MANAGER "org.freedesktop.systemd1"
#define WALLET "org.freedesktop.secrets"
#define WALLET_UNIT "/org/freedesktop/systemd1/unit/labwc_2dkwallet_2dportal_2eservice"
#define PROPERTIES "org.freedesktop.DBus.Properties"
#define MAX_SECRET 4096u

struct wallet {
    GDBusConnection *bus;
    SecretService *service;
    char *manager,*peer,*password;
    size_t password_len;
    guint32 uid;
};
static GVariant *call(struct wallet *w,const char *destination,const char *path,
                      const char *iface,const char *method,GVariant *args,
                      const GVariantType *type) {
    if (args) g_variant_ref_sink(args);
    GVariant *reply=NULL;
    if (w && w->bus && !g_dbus_connection_is_closed(w->bus))
        reply=g_dbus_connection_call_sync(w->bus,destination,path,iface,method,
            args,type,G_DBUS_CALL_FLAGS_NO_AUTO_START,2000,NULL,NULL);
    if (args) g_variant_unref(args);
    return reply;
}
static char *name_owner(struct wallet *w,const char *name) {
    GVariant *reply=call(w,BUS,BUS_PATH,BUS,"GetNameOwner",
        g_variant_new("(s)",name),G_VARIANT_TYPE("(s)"));
    if (!reply) return NULL;
    const char *value=NULL;
    g_variant_get(reply,"(&s)",&value);
    char *owner=value && strlen(value)<=255 && g_dbus_is_unique_name(value)
                 ? g_strdup(value):NULL;
    g_variant_unref(reply);
    return owner;
}
static int unix_value(struct wallet *w,const char *owner,const char *method,guint32 *value) {
    GVariant *reply=call(w,BUS,BUS_PATH,BUS,method,g_variant_new("(s)",owner),G_VARIANT_TYPE("(u)"));
    if (!reply) return 0;
    g_variant_get(reply,"(u)",value);
    g_variant_unref(reply);
    return 1;
}
static int main_pid(struct wallet *w,const char *manager,guint32 *pid) {
    GVariant *reply=call(w,manager,WALLET_UNIT,PROPERTIES,"Get",
        g_variant_new("(ss)","org.freedesktop.systemd1.Service","MainPID"),G_VARIANT_TYPE("(v)"));
    if (!reply) return 0;
    GVariant *boxed=g_variant_get_child_value(reply,0);
    GVariant *value=g_variant_get_variant(boxed);
    int valid=g_variant_is_of_type(value,G_VARIANT_TYPE_UINT32);
    if (valid) *pid=g_variant_get_uint32(value);
    g_variant_unref(value); g_variant_unref(boxed); g_variant_unref(reply);
    return valid && *pid>1;
}
static int same_bus(struct wallet *w,GDBusProxy *proxy) {
    GDBusConnection *other=g_dbus_proxy_get_connection(proxy);
    const char *a=g_dbus_connection_get_guid(w->bus);
    const char *b=other ? g_dbus_connection_get_guid(other):NULL;
    char *owner=g_dbus_proxy_get_name_owner(proxy);
    int good=a && b && !strcmp(a,b) && owner && w->peer && !strcmp(owner,w->peer) &&
        !g_dbus_connection_is_closed(other);
    g_free(owner);
    return good;
}
int lc_wallet_verify(void *handle) {
    struct wallet *w=handle;
    if (!w || !w->bus || !w->manager || !w->peer) return 0;
    char *manager=name_owner(w,MANAGER),*peer=name_owner(w,WALLET);
    guint32 manager_uid=0,wallet_uid=0,expected=0,actual=0;
    int good=manager && peer && !strcmp(manager,w->manager) && !strcmp(peer,w->peer) &&
        unix_value(w,manager,"GetConnectionUnixUser",&manager_uid) && manager_uid==w->uid &&
        unix_value(w,peer,"GetConnectionUnixUser",&wallet_uid) && wallet_uid==w->uid &&
        main_pid(w,manager,&expected) &&
        unix_value(w,peer,"GetConnectionUnixProcessID",&actual) && actual==expected;
    g_free(manager); g_free(peer);
    return good && (!w->service || same_bus(w,G_DBUS_PROXY(w->service)));
}
static char *wallet_token(const char *server,const char *username) {
    if (!server || !username || strncmp(server,"https://",8) ||
        strlen(server)>4096 || strlen(username)>4096 || !*username ||
        !g_utf8_validate(username,-1,NULL) || !g_utf8_validate(server,-1,NULL)) return NULL;
    const char *last=g_utf8_find_prev_char(username,username+strlen(username));
    if (!last || g_unichar_isspace(g_utf8_get_char(username)) ||
        g_unichar_isspace(g_utf8_get_char(last))) return NULL;
    for (const unsigned char *p=(const unsigned char *)username;*p;++p)
        if (*p<32 || *p==127 || *p==':') return NULL;
    /* Preserve the enrolled server spelling in the vendor attribute.
     * Canonical HTTP authority is independently validated by Nim. */
    char *lower=g_utf8_strdown(username,-1);
    if (!lower) return NULL;
    char *token=g_strconcat("caldav-password:",server,"|",lower,NULL);
    g_free(lower);
    return token;
}
void lc_wallet_forget(void *handle) {
    struct wallet *w=handle;
    if (w && w->password) {
        explicit_bzero(w->password,w->password_len);
        g_free(w->password);
        w->password=NULL;
        w->password_len=0;
    }
}
void lc_wallet_close(void *handle) {
    struct wallet *w=handle;
    if (!w) return;
    lc_wallet_forget(w);
    g_clear_object(&w->service);
    g_clear_object(&w->bus);
    g_free(w->manager); g_free(w->peer); g_free(w);
}
const char *lc_wallet_password(void *handle) {
    struct wallet *w=handle;
    return w ? w->password:NULL;
}
void *lc_wallet_open(const char *runtime,uint32_t uid,const char *server,const char *username) {
    if (!runtime || runtime[0]!='/' || !uid || getuid()!=uid || geteuid()!=uid ||
        strlen(runtime)>4090 || strpbrk(runtime,",;=\r\n")) return NULL;
    char resolved[PATH_MAX];
    struct stat s;
    if (!realpath(runtime,resolved) || strcmp(runtime,resolved) || lstat(runtime,&s) ||
        !S_ISDIR(s.st_mode) || s.st_uid!=uid || (s.st_mode&07777)!=0700) return NULL;
    char *path=g_strconcat(runtime,"/bus",NULL);
    char *address=g_strconcat("unix:path=",path,NULL);
    const char *env_address=g_getenv("DBUS_SESSION_BUS_ADDRESS"),*env_runtime=g_getenv("XDG_RUNTIME_DIR");
    int valid=!lstat(path,&s) && S_ISSOCK(s.st_mode) && s.st_uid==uid && s.st_nlink==1 &&
        env_address && !strcmp(env_address,address) && env_runtime && !strcmp(env_runtime,runtime);
    g_free(path);
    char *token=valid ? wallet_token(server,username):NULL;
    if (!token) { g_free(address); return NULL; }
    struct wallet *w=g_new0(struct wallet,1);
    w->uid=uid;
    w->bus=g_dbus_connection_new_for_address_sync(address,
        G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
        G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,NULL,NULL,NULL);
    g_free(address);
    if (!w->bus) goto fail;
    g_dbus_connection_set_exit_on_close(w->bus,FALSE);
    w->manager=name_owner(w,MANAGER);
    w->peer=name_owner(w,WALLET);
    if (!lc_wallet_verify(w)) goto fail;
    w->service=secret_service_open_sync(SECRET_TYPE_SERVICE,w->peer,
        SECRET_SERVICE_OPEN_SESSION|SECRET_SERVICE_LOAD_COLLECTIONS,NULL,NULL);
    if (!w->service || !lc_wallet_verify(w)) goto fail;
    static const SecretSchema schema={
        .name="org.freedesktop.Secret.Generic",.flags=SECRET_SCHEMA_DONT_MATCH_NAME,
        .attributes={{"service",SECRET_SCHEMA_ATTRIBUTE_STRING},
                     {"username",SECRET_SCHEMA_ATTRIBUTE_STRING},{NULL,0}}
    };
    GHashTable *attributes=g_hash_table_new(g_str_hash,g_str_equal);
    g_hash_table_insert(attributes,(gpointer)"service",(gpointer)"com.ianswope.Calix");
    g_hash_table_insert(attributes,(gpointer)"username",token);
    GError *error=NULL;
    GList *items=secret_service_search_sync(w->service,&schema,attributes,
        SECRET_SEARCH_ALL|SECRET_SEARCH_LOAD_SECRETS,NULL,&error);
    g_hash_table_unref(attributes);
    int found=0;
    if (!error && items && !items->next && SECRET_IS_ITEM(items->data) &&
        same_bus(w,G_DBUS_PROXY(items->data)) && !secret_item_get_locked(items->data)) {
        SecretValue *secret=secret_item_get_secret(items->data);
        if (secret) {
            gsize length=0;
            const char *bytes=secret_value_get(secret,&length);
            const char *text=secret_value_get_text(secret);
            if (bytes && text && length>0 && length<=MAX_SECRET &&
                !memchr(bytes,0,length) && g_utf8_validate(bytes,(gssize)length,NULL)) {
                found=1;
                for (gsize k=0;k<length;++k)
                    if ((unsigned char)bytes[k]<32 || (unsigned char)bytes[k]==127) found=0;
                if (found) {
                    w->password=g_strndup(bytes,length);
                    w->password_len=length;
                }
            }
            secret_value_unref(secret);
        }
    }
    g_clear_error(&error);
    g_list_free_full(items,g_object_unref);
    if (!found || !w->password || !lc_wallet_verify(w)) goto fail;
    g_free(token);
    return w;
fail:
    g_free(token); lc_wallet_close(w); return NULL;
}
int lc_wallet_fixture(void) {
    char *token=wallet_token("https://DAV.example:443","Example@Example.COM");
    int good=token && !strcmp(token,"caldav-password:https://DAV.example:443|example@example.com");
    g_free(token);
    return good && !wallet_token("https://example.test"," bad") &&
        !wallet_token("https://example.test","bad:login") &&
        !lc_wallet_verify(NULL) && !lc_wallet_password(NULL);
}
