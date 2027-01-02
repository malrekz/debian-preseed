#ifndef LC_GTK_VIEW_H
#define LC_GTK_VIEW_H
#include <stddef.h>
struct lc_gtk_row {
    const char *token,*title,*subtitle,*state;
};
enum lc_gtk_event {
    LC_REFRESH=1, LC_SELECT, LC_DETAILS, LC_EDIT, LC_CHANGED,
    LC_SAVE, LC_DISCARD, LC_RECOVER, LC_SCOPE,
    LC_PAUSE, LC_RESUME, LC_COMPLETE, LC_CANCEL, LC_CONFIRM, LC_ABORT,
    LC_PAUSE_ALL, LC_RESUME_ALL, LC_NEW, LC_LOCAL_FILTER, LC_BULK, LC_EXTENSION, LC_LINK, LC_SOURCE
};
/* GTK callbacks run exclusively on the main context. The const string
 * is borrowed only for the callback and copied by Nim when needed. */
typedef void (*lc_gtk_event_cb)(int event,const char *value,void *data);
typedef int (*lc_gtk_close_cb)(void *data);
typedef int (*lc_gtk_launch_cb)(void *app,int argc,char **argv);
typedef void (*lc_gtk_removed_cb)(void *window);
int lc_gtk_run(const char *id,int argc,char **argv,lc_gtk_launch_cb launch,
               lc_gtk_removed_cb removed);
void *lc_gtk_window(void *app,int manager,lc_gtk_event_cb event,
                    lc_gtk_close_cb close_cb,void *data);
void lc_gtk_startup(void *view,const char *message);
void lc_gtk_ready(void *view);
void lc_gtk_destroy(void *view);
void lc_gtk_present(void *view);
void lc_gtk_rows(void *view,const struct lc_gtk_row *rows,size_t count,
                 const char *selected);
void lc_gtk_scope(void *view,unsigned index);
void lc_gtk_source(void *view,unsigned index);
void lc_gtk_source_sensitive(void *view,int enabled);
/* Label vectors and their strings are borrowed read-only; GTK copies them. */
void lc_gtk_filter_options(void *view,const char *const *labels);
void lc_gtk_local_filter(void *view,unsigned index,int visible);
void lc_gtk_fields(void *view,const char *title,const char *description);
void lc_gtk_focus_title(void *view);
void lc_gtk_detail_view(void *view,int has_item,const char *title,
                        const char *schedule,const char *location,
                        const char *repeat_text,const char *reminders,
                        const char *description,const char *empty_heading,
                        const char *empty_body,int can_create,int show_retry);
const char *lc_gtk_title(void *view);
char *lc_gtk_description(void *view);
void lc_gtk_free(char *value);
void lc_gtk_status(void *view,const char *message,int busy);
void lc_gtk_controls(void *view,int navigate,int refresh,int details,
                     int edit,int fields,int save,int discard,int recover);
void lc_gtk_lifecycle(void *view,int pause,int resume,int complete,int cancel,
                      int confirm);
void lc_gtk_global_pause(void *view,int visible,int known,int paused,int enabled);
void lc_gtk_phone_scope(void *view,int phone);
struct lc_gtk_link_fields {
    const char *zone;
    unsigned desktop_lead,desktop_repeat,phone_lead,phone_repeat,urgency;
    int desktop_enabled,phone_enabled,sound,allow_dnd;
};
void lc_gtk_link_options(void *view,const char *const *desktop,const char *const *phone,const char *const *repeat,const char *const *urgency);
void lc_gtk_link_load(void *view,const struct lc_gtk_link_fields *fields);
int lc_gtk_local_zone(char *output,size_t capacity);
int lc_gtk_valid_zone(const char *zone);
int lc_gtk_civil_to_utc(const char *zone,int year,int month,int day,
                        int hour,int minute,int second,char output[17]);
int lc_gtk_utc_to_civil(const char *zone,const char *utc_compact,char output[20]);
int lc_gtk_link_read(void *view,struct lc_gtk_link_fields *fields);
void lc_gtk_link_mode(void *view,int editing,int editable,int available);
void lc_gtk_bulk(void *view,int visible,int enabled);
struct lc_gtk_form_fields {
    const char *civil,*zone,*offset;
    unsigned lead,recurrence,urgency;
    int sound,allow_dnd,paused;
};
void lc_gtk_form_options(void *view,const char *const *leads,
                         const char *const *recurrences,const char *const *urgencies);
void lc_gtk_form_reset(void *view,const char *zone);
void lc_gtk_form_mode(void *view,int mode,int editable,int create_allowed);
void lc_gtk_form_load(void *view,const struct lc_gtk_form_fields *fields);
int lc_gtk_form_read(void *view,struct lc_gtk_form_fields *fields);
struct lc_gtk_remote_fields {
    const char *location,*start,*finish,*due,*zone;
    unsigned collection,recurrence,duration;
};
void lc_gtk_remote_reset(void *view,const char *const *labels,const char *zone);
void lc_gtk_remote_load(void *view,const struct lc_gtk_remote_fields *fields);
void lc_gtk_remote_form_mode(void *view,int mode,int event,int editable,int create_allowed);
int lc_gtk_remote_form_read(void *view,struct lc_gtk_remote_fields *fields);
void lc_gtk_hold(void *app);
void lc_gtk_release(void *app);
int lc_gtk_id(char output[33]);
#endif
