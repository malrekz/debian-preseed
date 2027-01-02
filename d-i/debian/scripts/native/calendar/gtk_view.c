/* Thin GTK4 presentation binding. No state storage, network, credentials,
 * shell or calendar authority. Nim owns the typed view/controller state. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "gtk_view.h"
#include <gtk/gtk.h>
#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <sys/random.h>

typedef struct _CalendarRow CalendarRow;
typedef struct _CalendarRowClass CalendarRowClass;
struct _CalendarRow {
    GObject parent;
    char *token,*title,*subtitle,*state,*search;
};
struct _CalendarRowClass { GObjectClass parent; };
G_DEFINE_TYPE(CalendarRow,calendar_row,G_TYPE_OBJECT)
static void calendar_row_finalize(GObject *object) {
    CalendarRow *row = (CalendarRow *)object;
    g_free(row->token); g_free(row->title); g_free(row->subtitle);
    g_free(row->state); g_free(row->search);
    G_OBJECT_CLASS(calendar_row_parent_class)->finalize(object);
}
static void calendar_row_class_init(CalendarRowClass *klass) {
    G_OBJECT_CLASS(klass)->finalize = calendar_row_finalize;
}
static void calendar_row_init(CalendarRow *row) { (void)row; }
static CalendarRow *row_new(const struct lc_gtk_row *source) {
    CalendarRow *row = g_object_new(calendar_row_get_type(),NULL);
    row->token = g_strdup(source->token);
    row->title = g_strdup(source->title);
    row->subtitle = g_strdup(source->subtitle);
    row->state = g_strdup(source->state);
    char *search = g_strjoin(" ",row->title,row->subtitle,row->state,NULL);
    row->search = g_utf8_casefold(search,-1);
    g_free(search);
    return row;
}
/* Compare the complete displayed projection, not just its identity. */
static gboolean row_equals(GListModel *model,guint index,const struct lc_gtk_row *source) {
    CalendarRow *row=g_list_model_get_item(model,index);
    if (!row) return FALSE;
    gboolean equal=!g_strcmp0(row->token,source->token) &&
                   !g_strcmp0(row->title,source->title) &&
                   !g_strcmp0(row->subtitle,source->subtitle) &&
                   !g_strcmp0(row->state,source->state);
    g_object_unref(row);
    return equal;
}

struct view {
    GtkWidget *window,*search,*scope,*list,*title,*description,*status,*spinner;
    GtkWidget *startup_stack,*startup_content,*startup_page,*startup_spinner,*startup_label;
    GtkWidget *refresh,*details,*edit,*save,*discard,*recover,*extension;
    GtkWidget *pause,*resume,*complete,*cancel,*confirm,*abort,*review;
    GtkWidget *global_row,*global_state,*pause_all,*resume_all,*local_filter,*bulk;
    GtkWidget *heading,*intro,*toolbar,*actions,*new_button,*list_count,*empty;
    GtkWidget *source;
    GtkWidget *browse_box,*empty_detail,*empty_heading,*empty_body;
    GtkWidget *empty_new_btn,*empty_retry_btn,*empty_local_btn;
    GtkWidget *detail_card,*detail_title;
    GtkWidget *detail_schedule_row,*detail_schedule;
    GtkWidget *detail_location_row,*detail_location;
    GtkWidget *detail_repeat_row,*detail_repeat;
    GtkWidget *detail_reminders_row,*detail_reminders;
    GtkWidget *detail_notes_box,*detail_notes;
    GtkWidget *editor_box,*title_block,*desc_block;
    GtkWidget *form,*civil,*zone,*offset,*lead,*recurrence,*urgency,*sound,*allow_dnd,*paused;
    GtkWidget *remote_form,*collection,*collection_label,*location,*start,*finish,*due,*remote_zone;
    GtkWidget *finish_label,*due_label,*finish_control,*due_control,*remote_recurrence;
    GtkWidget *duration,*duration_label,*duration_control;
    GtkWidget *link_button,*link_expander,*link_form,*link_zone_label,*link_zone;
    GtkWidget *link_desktop,*link_desktop_repeat,*link_phone,*link_repeat,*link_urgency;
    GtkWidget *link_desktop_on,*link_phone_on,*link_sound,*link_dnd;
    int manager,phone_scope,source_index,event_scope;
    int remote_mode,link_mode,fields_editable,collection_placeholder;
    GListStore *store;
    GtkCustomFilter *filter;
    GtkFilterListModel *filtered;
    GtkSingleSelection *selection;
    char *query;
    lc_gtk_event_cb event;
    lc_gtk_close_cb close_cb;
    void *data;
    int syncing;
};
struct app_callbacks { lc_gtk_launch_cb launch; lc_gtk_removed_cb removed; };

static void free_view(gpointer data) {
    struct view *v = data;
    g_free(v->query);
    g_free(v);
}
static void emit(struct view *v,int action,const char *value) {
    if (!v->syncing && v->event) v->event(action,value ? value : "",v->data);
}
static GtkWidget *label(const char *text,const char *style) {
    GtkWidget *widget = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(widget),0);
    gtk_label_set_wrap(GTK_LABEL(widget),TRUE);
    if (style) gtk_widget_add_css_class(widget,style);
    return widget;
}

/* Pure GLib GTimeZone helpers. No global TZ mutation, no mktime(). */
static int valid_date_parts(int y,int m,int d,int hh,int mm,int ss) {
    if (y<1 || y>9999 || m<1 || m>12 || hh<0 || hh>23 || mm<0 || mm>59 || ss<0 || ss>59)
        return 0;
    int leap=(y%4==0) && (y%100!=0 || y%400==0);
    int dim=(m==2) ? (leap ? 29 : 28) : (m==4 || m==6 || m==9 || m==11) ? 30 : 31;
    return d>=1 && d<=dim;
}
static int parse_digits_n(const char *s,size_t count,int *out) {
    if (!s || !out || !count) return 0;
    int acc=0;
    for (size_t i=0;i<count;++i) {
        if (!isdigit((unsigned char)s[i])) return 0;
        acc=acc*10+(s[i]-'0');
    }
    *out=acc;
    return 1;
}
int lc_gtk_valid_zone(const char *zone) {
    if (!zone || !*zone || strnlen(zone,129)>128) return 0;
    GTimeZone *tz=g_time_zone_new_identifier(zone);
    if (!tz) return 0;
    const char *id=g_time_zone_get_identifier(tz);
    int ok=id && *id;
    g_time_zone_unref(tz);
    return ok;
}
int lc_gtk_civil_to_utc(const char *zone,int year,int month,int day,
                        int hour,int minute,int second,char output[17]) {
    if (!zone || !*zone || !output || strnlen(zone,129)>128 ||
            !valid_date_parts(year,month,day,hour,minute,second)) return -1;
    GTimeZone *tz=g_time_zone_new_identifier(zone);
    if (!tz) return -1;
    GDateTime *nominal=g_date_time_new_utc(year,month,day,hour,minute,(gdouble)second);
    if (!nominal) { g_time_zone_unref(tz); return -1; }
    gint64 scalar=g_date_time_to_unix(nominal);
    g_date_time_unref(nominal);
    int first_iv=g_time_zone_find_interval(tz,G_TIME_TYPE_UNIVERSAL,scalar-172800);
    int last_iv=g_time_zone_find_interval(tz,G_TIME_TYPE_UNIVERSAL,scalar+172800);
    if (first_iv<0 || last_iv<first_iv || last_iv-first_iv>32) {
        g_time_zone_unref(tz);
        return -1;
    }
    int count=0;
    gint64 results[2]={0,0};
    for (int i=first_iv;i<=last_iv;++i) {
        gint32 offset=g_time_zone_get_offset(tz,i);
        if (offset<-86400 || offset>86400) { g_time_zone_unref(tz); return -1; }
        gint64 candidate=scalar-(gint64)offset;
        GDateTime *utc_dt=g_date_time_new_from_unix_utc(candidate);
        if (!utc_dt) continue;
        GDateTime *local_dt=g_date_time_to_timezone(utc_dt,tz);
        g_date_time_unref(utc_dt);
        if (!local_dt) continue;
        int match=g_date_time_get_year(local_dt)==year &&
                  g_date_time_get_month(local_dt)==month &&
                  g_date_time_get_day_of_month(local_dt)==day &&
                  g_date_time_get_hour(local_dt)==hour &&
                  g_date_time_get_minute(local_dt)==minute &&
                  g_date_time_get_second(local_dt)==second &&
                  (g_date_time_get_utc_offset(local_dt)/G_TIME_SPAN_SECOND)==(gint64)offset;
        g_date_time_unref(local_dt);
        if (!match) continue;
        if ((count>0 && results[0]==candidate) || (count>1 && results[1]==candidate)) continue;
        if (count==2) { g_time_zone_unref(tz); return -1; }
        results[count++]=candidate;
    }
    g_time_zone_unref(tz);
    if (count==0) return 1;
    if (count>1) return 2;
    GDateTime *resolved=g_date_time_new_from_unix_utc(results[0]);
    if (!resolved) return -1;
    int ry=g_date_time_get_year(resolved);
    if (ry<1 || ry>9999) { g_date_time_unref(resolved); return -1; }
    g_snprintf(output,17,"%04d%02d%02dT%02d%02d%02dZ",
               ry,g_date_time_get_month(resolved),g_date_time_get_day_of_month(resolved),
               g_date_time_get_hour(resolved),g_date_time_get_minute(resolved),
               g_date_time_get_second(resolved));
    g_date_time_unref(resolved);
    return 0;
}
int lc_gtk_utc_to_civil(const char *zone,const char *utc_compact,char output[20]) {
    if (!utc_compact || !output || strlen(utc_compact)!=16 ||
            utc_compact[8]!='T' || utc_compact[15]!='Z') return 0;
    int y=0,m=0,d=0,hh=0,mm=0,ss=0;
    if (!parse_digits_n(utc_compact,4,&y) || !parse_digits_n(utc_compact+4,2,&m) ||
            !parse_digits_n(utc_compact+6,2,&d) || !parse_digits_n(utc_compact+9,2,&hh) ||
            !parse_digits_n(utc_compact+11,2,&mm) || !parse_digits_n(utc_compact+13,2,&ss) ||
            !valid_date_parts(y,m,d,hh,mm,ss)) return 0;
    GTimeZone *tz=(zone && *zone && strnlen(zone,129)<=128) ?
        g_time_zone_new_identifier(zone) : g_time_zone_new_local();
    if (!tz) return 0;
    GDateTime *utc=g_date_time_new_utc(y,m,d,hh,mm,(gdouble)ss);
    if (!utc) { g_time_zone_unref(tz); return 0; }
    GDateTime *local=g_date_time_to_timezone(utc,tz);
    g_date_time_unref(utc);
    g_time_zone_unref(tz);
    if (!local) return 0;
    int ly=g_date_time_get_year(local),lm=g_date_time_get_month(local),
        ld=g_date_time_get_day_of_month(local),lh=g_date_time_get_hour(local),
        lmin=g_date_time_get_minute(local),ls=g_date_time_get_second(local);
    g_date_time_unref(local);
    if (ly<1 || ly>9999) return 0;
    if (ls==0) g_snprintf(output,20,"%04d-%02d-%02d %02d:%02d",ly,lm,ld,lh,lmin);
    else g_snprintf(output,20,"%04d-%02d-%02d %02d:%02d:%02d",ly,lm,ld,lh,lmin,ls);
    return 1;
}

static GTimeZone *active_remote_zone(struct view *v,char *name_out,size_t name_cap) {
    GTimeZone *tz=NULL;
    if (v && v->remote_zone) {
        const char *raw=gtk_editable_get_text(GTK_EDITABLE(v->remote_zone));
        if (raw) {
            while (*raw==' ' || *raw=='\t') ++raw;
            size_t len=strnlen(raw,129);
            while (len>0 && (raw[len-1]==' ' || raw[len-1]=='\t')) --len;
            if (len>0 && len<=128) {
                char buf[129];
                memcpy(buf,raw,len);
                buf[len]='\0';
                tz=g_time_zone_new_identifier(buf);
            }
        }
    }
    if (!tz) tz=g_time_zone_new_local();
    if (!tz) tz=g_time_zone_new_utc();
    if (name_out && name_cap) {
        const char *id=tz ? g_time_zone_get_identifier(tz) : "UTC";
        g_snprintf(name_out,name_cap,"%s",(id && *id) ? id : "UTC");
    }
    return tz;
}

/* The picker is presentation-only: the typed Nim controller converts and
 * validates canonical UTC/DATE fields and owns all provider operations.
 * Its state lives with the popover and never outlives the entry. */
struct schedule_picker {
    struct view *view;
    int is_start;
    GtkWidget *entry,*popover,*calendar,*date_only,*time_row,*zone_hint,*hour,*minute;
};
static void schedule_kind(GtkCheckButton *button,gpointer data) {
    struct schedule_picker *p=data;
    gtk_widget_set_sensitive(p->time_row,!gtk_check_button_get_active(button));
}
static GDateTime *parse_picker_value(const char *raw,GTimeZone *tz,gboolean *date_only) {
    *date_only=FALSE;
    if (!raw || !tz) return NULL;
    while (*raw==' ' || *raw=='\t') ++raw;
    size_t len=strlen(raw);
    while (len>0 && (raw[len-1]==' ' || raw[len-1]=='\t')) --len;
    if (!len || len>32) return NULL;
    char s[33];
    memcpy(s,raw,len);
    s[len]='\0';
    int y=0,m=0,d=0,hh=0,mm=0,ss=0;
    if (len==8 && parse_digits_n(s,4,&y) && parse_digits_n(s+4,2,&m) && parse_digits_n(s+6,2,&d) &&
            valid_date_parts(y,m,d,0,0,0)) {
        *date_only=TRUE;
        return g_date_time_new(tz,y,m,d,0,0,0.0);
    }
    if (len==10 && s[4]=='-' && s[7]=='-' &&
            parse_digits_n(s,4,&y) && parse_digits_n(s+5,2,&m) && parse_digits_n(s+8,2,&d) &&
            valid_date_parts(y,m,d,0,0,0)) {
        *date_only=TRUE;
        return g_date_time_new(tz,y,m,d,0,0,0.0);
    }
    if ((len==16 || len==19) && s[4]=='-' && s[7]=='-' && (s[10]==' ' || s[10]=='T') && s[13]==':' &&
            (len==16 || s[16]==':') &&
            parse_digits_n(s,4,&y) && parse_digits_n(s+5,2,&m) && parse_digits_n(s+8,2,&d) &&
            parse_digits_n(s+11,2,&hh) && parse_digits_n(s+14,2,&mm) &&
            (len==16 || parse_digits_n(s+17,2,&ss)) &&
            valid_date_parts(y,m,d,hh,mm,ss)) {
        return g_date_time_new(tz,y,m,d,hh,mm,(gdouble)ss);
    }
    if (len==16 && s[8]=='T' && s[15]=='Z' &&
            parse_digits_n(s,4,&y) && parse_digits_n(s+4,2,&m) && parse_digits_n(s+6,2,&d) &&
            parse_digits_n(s+9,2,&hh) && parse_digits_n(s+11,2,&mm) && parse_digits_n(s+13,2,&ss) &&
            valid_date_parts(y,m,d,hh,mm,ss)) {
        GDateTime *utc=g_date_time_new_utc(y,m,d,hh,mm,(gdouble)ss);
        GDateTime *local=utc ? g_date_time_to_timezone(utc,tz) : NULL;
        if (utc) g_date_time_unref(utc);
        return local;
    }
    if (len==20 && s[19]=='Z') {
        GDateTime *utc=g_date_time_new_from_iso8601(s,NULL);
        GDateTime *local=utc ? g_date_time_to_timezone(utc,tz) : NULL;
        if (utc) g_date_time_unref(utc);
        return local;
    }
    return NULL;
}
static int entry_blank(GtkWidget *entry) {
    if (!entry) return 0;
    const char *text=gtk_editable_get_text(GTK_EDITABLE(entry));
    if (!text) return 1;
    while (*text) {
        if (*text!=' ' && *text!='\t') return 0;
        ++text;
    }
    return 1;
}
static void schedule_open(GtkWidget *widget,gpointer data) {
    (void)widget;
    struct schedule_picker *p=data;
    char zname[129];
    GTimeZone *tz=active_remote_zone(p->view,zname,sizeof zname);
    if (!tz) return;
    char hint[160];
    g_snprintf(hint,sizeof hint,"Time (%s)",zname);
    gtk_label_set_text(GTK_LABEL(p->zone_hint),hint);
    const char *value=gtk_editable_get_text(GTK_EDITABLE(p->entry));
    gboolean date_only=FALSE;
    GDateTime *date=parse_picker_value(value,tz,&date_only);
    if (!date) {
        date=g_date_time_new_now(tz);
        date_only=FALSE;
    }
    g_time_zone_unref(tz);
    if (!date) return;
    gtk_calendar_set_date(GTK_CALENDAR(p->calendar),date);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(p->hour),(double)g_date_time_get_hour(date));
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(p->minute),(double)g_date_time_get_minute(date));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(p->date_only),date_only);
    schedule_kind(GTK_CHECK_BUTTON(p->date_only),p);
    g_date_time_unref(date);
}
static void schedule_apply(GtkButton *button,gpointer data) {
    (void)button;
    struct schedule_picker *p=data;
    GDateTime *date=gtk_calendar_get_date(GTK_CALENDAR(p->calendar));
    if (!date) return;
    int y=g_date_time_get_year(date),m=g_date_time_get_month(date),d=g_date_time_get_day_of_month(date);
    gboolean all_day=gtk_check_button_get_active(GTK_CHECK_BUTTON(p->date_only));
    char value[21];
    int hh=0,mm=0;
    if (all_day) {
        g_snprintf(value,sizeof value,"%04d-%02d-%02d",y,m,d);
    } else {
        gtk_spin_button_update(GTK_SPIN_BUTTON(p->hour));
        gtk_spin_button_update(GTK_SPIN_BUTTON(p->minute));
        hh=gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(p->hour));
        mm=gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(p->minute));
        g_snprintf(value,sizeof value,"%04d-%02d-%02d %02d:%02d",y,m,d,hh,mm);
    }
    g_date_time_unref(date);
    gtk_editable_set_text(GTK_EDITABLE(p->entry),value);
    if (p->is_start && p->view && p->view->finish && p->view->finish_control &&
            gtk_widget_get_visible(p->view->finish_control) && entry_blank(p->view->finish)) {
        GTimeZone *tz=active_remote_zone(p->view,NULL,0);
        if (tz) {
            GDateTime *start_dt=g_date_time_new(tz,y,m,d,all_day ? 0 : hh,all_day ? 0 : mm,0.0);
            GDateTime *end_dt=start_dt ? (all_day ? g_date_time_add_days(start_dt,1) : g_date_time_add_hours(start_dt,1)) : NULL;
            if (end_dt) {
                char end_val[21];
                if (all_day) {
                    g_snprintf(end_val,sizeof end_val,"%04d-%02d-%02d",
                               g_date_time_get_year(end_dt),g_date_time_get_month(end_dt),
                               g_date_time_get_day_of_month(end_dt));
                } else {
                    g_snprintf(end_val,sizeof end_val,"%04d-%02d-%02d %02d:%02d",
                               g_date_time_get_year(end_dt),g_date_time_get_month(end_dt),
                               g_date_time_get_day_of_month(end_dt),g_date_time_get_hour(end_dt),
                               g_date_time_get_minute(end_dt));
                }
                gtk_editable_set_text(GTK_EDITABLE(p->view->finish),end_val);
                g_date_time_unref(end_dt);
            }
            if (start_dt) g_date_time_unref(start_dt);
            g_time_zone_unref(tz);
        }
    }
    gtk_popover_popdown(GTK_POPOVER(p->popover));
}
static GtkWidget *schedule_control(struct view *v,GtkWidget *entry,int is_start) {
    struct schedule_picker *p=g_new0(struct schedule_picker,1);
    p->view=v;
    p->is_start=is_start;
    p->entry=entry;
    GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
    gtk_widget_set_hexpand(row,TRUE);
    gtk_widget_set_hexpand(entry,TRUE);
    gtk_box_append(GTK_BOX(row),entry);
    GtkWidget *menu=gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(menu),"x-office-calendar-symbolic");
    gtk_widget_set_tooltip_text(menu,"Choose date and time");
    gtk_accessible_update_property(GTK_ACCESSIBLE(menu),GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Choose date and time",-1);
    gtk_box_append(GTK_BOX(row),menu);
    p->popover=gtk_popover_new();
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(menu),p->popover);
    g_object_set_data_full(G_OBJECT(p->popover),"lc-schedule-picker",p,g_free);
    GtkWidget *content=gtk_box_new(GTK_ORIENTATION_VERTICAL,8);
    gtk_widget_set_margin_top(content,12);
    gtk_widget_set_margin_bottom(content,12);
    gtk_widget_set_margin_start(content,12);
    gtk_widget_set_margin_end(content,12);
    p->calendar=gtk_calendar_new();
    gtk_box_append(GTK_BOX(content),p->calendar);
    p->date_only=gtk_check_button_new_with_mnemonic("_All day (date only)");
    gtk_box_append(GTK_BOX(content),p->date_only);
    p->zone_hint=label("Time","dim-label");
    gtk_box_append(GTK_BOX(content),p->zone_hint);
    p->time_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_box_append(GTK_BOX(content),p->time_row);
    p->hour=gtk_spin_button_new_with_range(0,23,1);
    p->minute=gtk_spin_button_new_with_range(0,59,1);
    GtkWidget *fields[]={p->hour,p->minute};
    const char *names[]={"Hour","Minute"};
    for (int i=0;i<2;++i) {
        gtk_spin_button_set_numeric(GTK_SPIN_BUTTON(fields[i]),TRUE);
        gtk_spin_button_set_wrap(GTK_SPIN_BUTTON(fields[i]),TRUE);
        GtkWidget *column=gtk_box_new(GTK_ORIENTATION_VERTICAL,4);
        GtkWidget *caption=label(names[i],"dim-label");
        gtk_accessible_update_property(GTK_ACCESSIBLE(fields[i]),GTK_ACCESSIBLE_PROPERTY_LABEL,names[i],-1);
        gtk_box_append(GTK_BOX(column),caption);
        gtk_box_append(GTK_BOX(column),fields[i]);
        gtk_box_append(GTK_BOX(p->time_row),column);
    }
    GtkWidget *apply=gtk_button_new_with_mnemonic("_Use date");
    gtk_widget_add_css_class(apply,"suggested-action");
    gtk_box_append(GTK_BOX(content),apply);
    gtk_popover_set_child(GTK_POPOVER(p->popover),content);
    g_signal_connect(p->popover,"show",G_CALLBACK(schedule_open),p);
    g_signal_connect(p->date_only,"toggled",G_CALLBACK(schedule_kind),p);
    g_signal_connect(apply,"clicked",G_CALLBACK(schedule_apply),p);
    return row;
}

static void factory_setup(GtkSignalListItemFactory *factory,GtkListItem *item,gpointer data) {
    (void)factory; (void)data;
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL,4);
    gtk_widget_set_margin_top(box,9); gtk_widget_set_margin_bottom(box,9);
    gtk_widget_set_margin_start(box,10); gtk_widget_set_margin_end(box,10);
    GtkWidget *title = label("","heading");
    GtkWidget *subtitle = label("","dim-label");
    GtkWidget *state = label("","caption");
    gtk_widget_add_css_class(box,"calendar-row");
    gtk_widget_add_css_class(state,"calendar-state");
    gtk_widget_set_halign(state,GTK_ALIGN_START);
    gtk_label_set_wrap(GTK_LABEL(title),FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(title),PANGO_ELLIPSIZE_END);
    gtk_label_set_wrap(GTK_LABEL(subtitle),FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(subtitle),PANGO_ELLIPSIZE_END);
    gtk_box_append(GTK_BOX(box),title);
    gtk_box_append(GTK_BOX(box),subtitle);
    gtk_box_append(GTK_BOX(box),state);
    gtk_list_item_set_child(item,box);
}
static void factory_bind(GtkSignalListItemFactory *factory,GtkListItem *item,gpointer data) {
    (void)factory; (void)data;
    CalendarRow *row = gtk_list_item_get_item(item);
    GtkWidget *box = gtk_list_item_get_child(item);
    if (!row || !box) return;
    GtkWidget *title = gtk_widget_get_first_child(box);
    GtkWidget *subtitle = gtk_widget_get_next_sibling(title);
    GtkWidget *state = gtk_widget_get_next_sibling(subtitle);
    gtk_label_set_text(GTK_LABEL(title),*row->title ? row->title : "(Untitled)");
    gtk_label_set_text(GTK_LABEL(subtitle),row->subtitle);
    gtk_label_set_text(GTK_LABEL(state),row->state);
}
static gboolean matches_filter(gpointer item,gpointer data) {
    struct view *v = data;
    CalendarRow *row = item;
    return !v->query || !*v->query || (row->search && strstr(row->search,v->query));
}
static void count_changed(GListModel *model,guint position,guint removed,guint added,gpointer data) {
    (void)position; (void)removed; (void)added;
    struct view *v=data;
    guint n=g_list_model_get_n_items(model);
    guint total=g_list_model_get_n_items(G_LIST_MODEL(v->store));
    char text[64];
    if (v->query && *v->query && n!=total)
        g_snprintf(text,sizeof text,"%u of %u items",n,total);
    else
        g_snprintf(text,sizeof text,"%u %s",n,n==1 ? "item" : "items");
    gtk_label_set_text(GTK_LABEL(v->list_count),text);
    gtk_label_set_text(GTK_LABEL(v->empty),total ?
        "No matches. Clear the search to see other items." :
        "No items yet.");
    gtk_widget_set_visible(v->empty,n==0);
}
static void search_changed(GtkSearchEntry *entry,gpointer data) {
    struct view *v = data;
    const char *text = gtk_editable_get_text(GTK_EDITABLE(entry));
    g_free(v->query);
    v->query = g_utf8_casefold(text,-1);
    gtk_filter_changed(GTK_FILTER(v->filter),GTK_FILTER_CHANGE_DIFFERENT);
    count_changed(G_LIST_MODEL(v->filtered),0,0,0,v);
}
static void selected(GObject *object,GParamSpec *param,gpointer data) {
    (void)object; (void)param;
    struct view *v = data;
    CalendarRow *row = gtk_single_selection_get_selected_item(v->selection);
    emit(v,LC_SELECT,row ? row->token : "");
}
static void row_activated(GtkListView *list,guint position,gpointer data) {
    struct view *v=data;
    if (v->syncing || !gtk_widget_is_sensitive(GTK_WIDGET(list)) ||
            position>=g_list_model_get_n_items(G_LIST_MODEL(v->filtered))) return;
    gtk_single_selection_set_selected(v->selection,position);
    /* Selection first; the controller remains the sole authority for the
     * detail request, revision, source and in-flight operation gates. */
    if (gtk_widget_is_sensitive(v->details)) emit(v,LC_DETAILS,"");
}
static void scope_changed(GObject *object,GParamSpec *param,gpointer data) {
    (void)param;
    struct view *v = data;
    unsigned index = gtk_drop_down_get_selected(GTK_DROP_DOWN(object));
    char value[16];
    g_snprintf(value,sizeof value,"%u",index);
    emit(v,LC_SCOPE,value);
}
static void source_changed(GObject *object,GParamSpec *param,gpointer data) {
    (void)param;
    unsigned index=gtk_drop_down_get_selected(GTK_DROP_DOWN(object));
    char value[16];
    g_snprintf(value,sizeof value,"%u",index);
    emit(data,LC_SOURCE,value);
}
static void switch_local_clicked(GtkButton *button,gpointer data) {
    (void)button;
    emit(data,LC_SOURCE,"1");
}
static void local_filter_changed(GObject *object,GParamSpec *param,gpointer data) {
    (void)param;
    unsigned index=gtk_drop_down_get_selected(GTK_DROP_DOWN(object));
    char value[16];
    g_snprintf(value,sizeof value,"%u",index);
    emit(data,LC_LOCAL_FILTER,value);
}
static void clicked(GtkButton *button,gpointer data) {
    struct view *v = data;
    int action = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button),"lc-action"));
    emit(v,action,"");
}
static void text_changed(GObject *object,gpointer data) {
    (void)object; emit(data,LC_CHANGED,"");
}
static void remote_zone_changed(GObject *object,gpointer data) {
    struct view *v=data;
    if (!v || v->syncing) return;
    if (v->link_zone) {
        int prev=v->syncing;
        v->syncing=1;
        gtk_editable_set_text(GTK_EDITABLE(v->link_zone),
                              gtk_editable_get_text(GTK_EDITABLE(object)));
        v->syncing=prev;
    }
    emit(v,LC_CHANGED,"");
}
/* The delivery toggles are independent consent controls. Keep the saved
 * timing values intact when a channel is disabled; only its controls become
 * insensitive. Time zone is always editable and never gated by delivery toggles. */
static void link_channel_sensitivity(struct view *v) {
    gboolean local=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_desktop_on));
    gboolean phone=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_phone_on));
    gtk_widget_set_sensitive(v->link_desktop,local);
    gtk_widget_set_sensitive(v->link_desktop_repeat,local);
    gtk_widget_set_sensitive(v->link_sound,local);
    gtk_widget_set_sensitive(v->link_dnd,local);
    gtk_widget_set_sensitive(v->link_phone,phone);
    gtk_widget_set_sensitive(v->link_repeat,phone);
    gtk_widget_set_sensitive(v->link_urgency,local || phone);
    gtk_widget_set_sensitive(v->link_zone,TRUE);
}
static void link_channel_changed(GtkCheckButton *button,gpointer data) {
    (void)button;
    struct view *v=data;
    link_channel_sensitivity(v);
    emit(v,LC_CHANGED,"");
}
static void form_choice_changed(GObject *object,GParamSpec *param,gpointer data) {
    (void)object; (void)param; emit(data,LC_CHANGED,"");
}
static gboolean closing(GtkWindow *window,gpointer data) {
    (void)window;
    struct view *v = data;
    return v->close_cb ? v->close_cb(v->data)!=0 : FALSE;
}
static void duration_preset(GtkButton *button,gpointer data) {
    struct view *v=data;
    int minutes=GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button),"lc-duration-minutes"));
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(v->duration),minutes);
}
static GtkWidget *button(struct view *v,const char *text,int action,const char *style) {
    GtkWidget *widget = gtk_button_new_with_mnemonic(text);
    if (style) gtk_widget_add_css_class(widget,style);
    g_object_set_data(G_OBJECT(widget),"lc-action",GINT_TO_POINTER(action));
    g_signal_connect(widget,"clicked",G_CALLBACK(clicked),v);
    return widget;
}
static GtkWidget *meta_row(const char *caption,GtkWidget **value_out) {
    GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12);
    GtkWidget *key=label(caption,"dim-label");
    gtk_label_set_wrap(GTK_LABEL(key),FALSE);
    gtk_widget_set_size_request(key,92,-1);
    GtkWidget *val=label("",NULL);
    gtk_label_set_selectable(GTK_LABEL(val),TRUE);
    gtk_widget_set_hexpand(val,TRUE);
    gtk_box_append(GTK_BOX(row),key);
    gtk_box_append(GTK_BOX(row),val);
    *value_out=val;
    return row;
}
static void update_calendar_pane(struct view *v) {
    if (!v || v->manager || !v->browse_box || !v->editor_box) return;
    int editing_any=(v->remote_mode!=0) || (v->link_mode==1) || v->fields_editable;
    gtk_widget_set_visible(v->browse_box,!editing_any);
    gtk_widget_set_visible(v->editor_box,editing_any);
    if (v->desc_block) gtk_widget_set_visible(v->desc_block,v->link_mode!=1);
}

void *lc_gtk_window(void *app,int manager,lc_gtk_event_cb event,
                    lc_gtk_close_cb close_cb,void *data) {
    if (!GTK_IS_APPLICATION(app) || !event || !close_cb) return NULL;
    struct view *v = g_new0(struct view,1);
    v->manager=manager;
    v->event=event; v->close_cb=close_cb; v->data=data; v->syncing=1;
    v->window = gtk_application_window_new(GTK_APPLICATION(app));
    g_object_set_data_full(G_OBJECT(v->window),"lc-view",v,free_view);
    gtk_window_set_title(GTK_WINDOW(v->window),manager ? "Reminder Manager" : "Calendar & Tasks");
    gtk_window_set_default_size(GTK_WINDOW(v->window),manager ? 940 : 980,680);
    gtk_window_set_icon_name(GTK_WINDOW(v->window),manager ? "org.labwc.LocalReminders" : "org.labwc.CalendarActions");
    gtk_widget_add_css_class(v->window,"labwc-calendar-window");
    /* Use the active GTK theme; do not install a client titlebar or force a
     * second palette. The provider belongs to this application display. */
    GdkDisplay *display=gtk_widget_get_display(v->window);
    if (!g_object_get_data(G_OBJECT(display),"lc-calendar-style")) {
        GtkCssProvider *css=gtk_css_provider_new();
        gtk_css_provider_load_from_string(css,
        ".labwc-calendar-window .calendar-navigation { padding: 8px 10px; border-radius: 12px; background: alpha(currentColor,0.055); }"
        ".labwc-calendar-window .calendar-card { border: 1px solid alpha(currentColor,0.14); border-radius: 12px; padding: 4px; }"
        ".labwc-calendar-window .calendar-detail-box { border: 1px solid alpha(currentColor,0.12); border-radius: 12px; padding: 14px; background: alpha(currentColor,0.03); }"
        ".labwc-calendar-window .calendar-row { padding: 3px; }"
        ".labwc-calendar-window .calendar-state { padding: 2px 8px; border-radius: 8px; background: alpha(currentColor,0.08); }"
        ".labwc-calendar-window .calendar-status { padding: 8px 12px; border-radius: 10px; background: alpha(currentColor,0.055); }");
        gtk_style_context_add_provider_for_display(display,GTK_STYLE_PROVIDER(css),GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
        g_object_set_data(G_OBJECT(display),"lc-calendar-style",GINT_TO_POINTER(1));
        g_object_unref(css);
    }
    /* Labwc owns the ordinary window frame and title bar. All application
     * controls belong to the content, never a GtkHeaderBar/titlebar. */
    GtkWidget *root=gtk_box_new(GTK_ORIENTATION_VERTICAL,10);
    gtk_widget_set_margin_top(root,14); gtk_widget_set_margin_bottom(root,14);
    gtk_widget_set_margin_start(root,16); gtk_widget_set_margin_end(root,16);
    GtkWidget *navigation=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_widget_add_css_class(navigation,"calendar-navigation");
    const char *calendar_scopes[] = {"Events","Pending tasks","All tasks",NULL};
    const char *manager_scopes[] = {"Local reminders","Calendar-linked reminders",NULL};
    v->scope=gtk_drop_down_new_from_strings(manager ? manager_scopes : calendar_scopes);
    gtk_drop_down_set_enable_search(GTK_DROP_DOWN(v->scope),FALSE);
    gtk_box_append(GTK_BOX(navigation),v->scope);
    if (!manager) {
        GtkWidget *source_label=gtk_label_new_with_mnemonic("_Source");
        gtk_widget_add_css_class(source_label,"dim-label");
        gtk_widget_set_margin_start(source_label,6);
        const char *choices[]={"Online · Fruux","Local",NULL};
        v->source=gtk_drop_down_new_from_strings(choices);
        gtk_drop_down_set_enable_search(GTK_DROP_DOWN(v->source),FALSE);
        gtk_label_set_mnemonic_widget(GTK_LABEL(source_label),v->source);
        gtk_widget_set_tooltip_text(v->source,"Choose between Online · Fruux and Local storage");
        gtk_box_append(GTK_BOX(navigation),source_label);
        gtk_box_append(GTK_BOX(navigation),v->source);
        g_signal_connect(v->source,"notify::selected",G_CALLBACK(source_changed),v);
    }
    GtkWidget *nav_spacer=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,0);
    gtk_widget_set_hexpand(nav_spacer,TRUE);
    gtk_box_append(GTK_BOX(navigation),nav_spacer);
    v->refresh=button(v,"_Refresh",LC_REFRESH,NULL);
    gtk_box_append(GTK_BOX(navigation),v->refresh);
    v->extension=button(v,"_Sort",LC_EXTENSION,NULL);
    gtk_widget_set_tooltip_text(v->extension,"Apply optional presentation.lua sort preference");
    gtk_box_append(GTK_BOX(navigation),v->extension);
    v->new_button=button(v,manager ? "_New reminder" : "_New event",LC_NEW,"suggested-action");
    gtk_box_append(GTK_BOX(navigation),v->new_button);
    gtk_box_append(GTK_BOX(root),navigation);

    /* The first visible frame is either the initialized content or a
     * route-specific loading page. Never map a provisional editing form.
     * No transition animation: publish the completed projection atomically. */
    v->startup_stack=gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(v->startup_stack),GTK_STACK_TRANSITION_TYPE_NONE);
    v->startup_content=root;
    gtk_stack_add_named(GTK_STACK(v->startup_stack),root,"content");
    v->startup_page=gtk_box_new(GTK_ORIENTATION_VERTICAL,12);
    gtk_widget_set_halign(v->startup_page,GTK_ALIGN_CENTER);
    gtk_widget_set_valign(v->startup_page,GTK_ALIGN_CENTER);
    v->startup_spinner=gtk_spinner_new();
    gtk_widget_set_halign(v->startup_spinner,GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(v->startup_page),v->startup_spinner);
    v->startup_label=label("","title-2");
    gtk_label_set_xalign(GTK_LABEL(v->startup_label),0.5);
    gtk_box_append(GTK_BOX(v->startup_page),v->startup_label);
    gtk_stack_add_named(GTK_STACK(v->startup_stack),v->startup_page,"loading");
    gtk_stack_set_visible_child(GTK_STACK(v->startup_stack),root);
    gtk_window_set_child(GTK_WINDOW(v->window),v->startup_stack);

    GtkWidget *paned=gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_vexpand(paned,TRUE);
    gtk_box_append(GTK_BOX(root),paned);
    GtkWidget *left=gtk_box_new(GTK_ORIENTATION_VERTICAL,8);
    gtk_widget_set_size_request(left,250,-1);
    gtk_paned_set_start_child(GTK_PANED(paned),left);
    gtk_paned_set_resize_start_child(GTK_PANED(paned),FALSE);
    gtk_paned_set_shrink_start_child(GTK_PANED(paned),TRUE);
    gtk_paned_set_position(GTK_PANED(paned),310);
    v->search=gtk_search_entry_new();
    g_object_set(v->search,"placeholder-text","Search items",NULL);
    gtk_box_append(GTK_BOX(left),v->search);
    v->list_count=label("0 items","dim-label");
    gtk_box_append(GTK_BOX(left),v->list_count);
    if (manager) {
        v->local_filter=gtk_drop_down_new(NULL,NULL);
        gtk_widget_set_tooltip_text(v->local_filter,"Filter standalone reminders by due time or status");
        gtk_box_append(GTK_BOX(left),v->local_filter);
        g_signal_connect(v->local_filter,"notify::selected",G_CALLBACK(local_filter_changed),v);
    }
    v->store=g_list_store_new(calendar_row_get_type());
    v->filter=gtk_custom_filter_new(matches_filter,v,NULL);
    v->filtered=gtk_filter_list_model_new(G_LIST_MODEL(v->store),GTK_FILTER(v->filter));
    v->selection=gtk_single_selection_new(G_LIST_MODEL(v->filtered));
    gtk_single_selection_set_autoselect(v->selection,FALSE);
    gtk_single_selection_set_can_unselect(v->selection,TRUE);
    GtkListItemFactory *factory=gtk_signal_list_item_factory_new();
    g_signal_connect(factory,"setup",G_CALLBACK(factory_setup),NULL);
    g_signal_connect(factory,"bind",G_CALLBACK(factory_bind),NULL);
    v->list=gtk_list_view_new(GTK_SELECTION_MODEL(v->selection),factory);
    gtk_widget_set_tooltip_text(v->list,"Click an item to view its details; press Enter to reload.");
    g_signal_connect(v->list,"activate",G_CALLBACK(row_activated),v);
    GtkWidget *scroll=gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scroll,TRUE);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),v->list);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_widget_add_css_class(scroll,"calendar-card");
    gtk_list_view_set_show_separators(GTK_LIST_VIEW(v->list),TRUE);
    gtk_box_append(GTK_BOX(left),scroll);
    v->empty=label("No items yet.","dim-label");
    gtk_widget_set_margin_top(v->empty,6);
    gtk_widget_set_visible(v->empty,TRUE);
    gtk_box_append(GTK_BOX(left),v->empty);

    GtkWidget *right=gtk_box_new(GTK_ORIENTATION_VERTICAL,10);
    gtk_widget_set_margin_start(right,16);
    GtkWidget *right_scroll=gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(right_scroll),GTK_POLICY_AUTOMATIC,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(right_scroll),right);
    gtk_paned_set_end_child(GTK_PANED(paned),right_scroll);
    gtk_paned_set_shrink_end_child(GTK_PANED(paned),TRUE);

    if (!manager) {
        /* Streamlined read-only browse / item view for Calendar & Tasks. */
        v->browse_box=gtk_box_new(GTK_ORIENTATION_VERTICAL,12);
        gtk_widget_set_vexpand(v->browse_box,TRUE);
        gtk_box_append(GTK_BOX(right),v->browse_box);

        v->empty_detail=gtk_box_new(GTK_ORIENTATION_VERTICAL,10);
        gtk_widget_add_css_class(v->empty_detail,"calendar-detail-box");
        gtk_widget_set_valign(v->empty_detail,GTK_ALIGN_START);
        v->empty_heading=label("Events","title-2");
        v->empty_body=label("Select an item from the list or create a new one.","dim-label");
        GtkWidget *empty_actions=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
        v->empty_new_btn=button(v,"_New event",LC_NEW,"suggested-action");
        v->empty_retry_btn=button(v,"Re_try refresh",LC_REFRESH,"suggested-action");
        v->empty_local_btn=gtk_button_new_with_mnemonic("Switch to _Local");
        g_signal_connect(v->empty_local_btn,"clicked",G_CALLBACK(switch_local_clicked),v);
        gtk_widget_set_visible(v->empty_retry_btn,FALSE);
        gtk_widget_set_visible(v->empty_local_btn,FALSE);
        gtk_box_append(GTK_BOX(empty_actions),v->empty_new_btn);
        gtk_box_append(GTK_BOX(empty_actions),v->empty_retry_btn);
        gtk_box_append(GTK_BOX(empty_actions),v->empty_local_btn);
        gtk_box_append(GTK_BOX(v->empty_detail),v->empty_heading);
        gtk_box_append(GTK_BOX(v->empty_detail),v->empty_body);
        gtk_box_append(GTK_BOX(v->empty_detail),empty_actions);
        gtk_box_append(GTK_BOX(v->browse_box),v->empty_detail);

        v->detail_card=gtk_box_new(GTK_ORIENTATION_VERTICAL,12);
        gtk_widget_set_visible(v->detail_card,FALSE);
        v->detail_title=label("","title-2");
        gtk_label_set_selectable(GTK_LABEL(v->detail_title),TRUE);
        gtk_box_append(GTK_BOX(v->detail_card),v->detail_title);

        v->toolbar=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
        v->edit=button(v,"_Edit",LC_EDIT,NULL);
        v->link_button=button(v,"Re_minders",LC_LINK,NULL);
        v->complete=button(v,"_Complete",LC_COMPLETE,NULL);
        v->cancel=button(v,"_Delete",LC_CANCEL,"destructive-action");
        v->details=button(v,"Re_load",LC_DETAILS,NULL);
        gtk_widget_set_visible(v->details,FALSE);
        gtk_widget_set_visible(v->link_button,FALSE);
        gtk_box_append(GTK_BOX(v->toolbar),v->edit);
        gtk_box_append(GTK_BOX(v->toolbar),v->link_button);
        gtk_box_append(GTK_BOX(v->toolbar),v->complete);
        gtk_box_append(GTK_BOX(v->toolbar),v->cancel);
        gtk_box_append(GTK_BOX(v->toolbar),v->details);
        v->actions=v->toolbar;
        gtk_box_append(GTK_BOX(v->detail_card),v->toolbar);

        GtkWidget *meta=gtk_box_new(GTK_ORIENTATION_VERTICAL,8);
        gtk_widget_add_css_class(meta,"calendar-detail-box");
        v->detail_schedule_row=meta_row("When",&v->detail_schedule);
        v->detail_location_row=meta_row("Location",&v->detail_location);
        v->detail_repeat_row=meta_row("Repeat",&v->detail_repeat);
        v->detail_reminders_row=meta_row("Reminders",&v->detail_reminders);
        gtk_box_append(GTK_BOX(meta),v->detail_schedule_row);
        gtk_box_append(GTK_BOX(meta),v->detail_location_row);
        gtk_box_append(GTK_BOX(meta),v->detail_repeat_row);
        gtk_box_append(GTK_BOX(meta),v->detail_reminders_row);
        gtk_box_append(GTK_BOX(v->detail_card),meta);

        v->detail_notes_box=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
        gtk_widget_add_css_class(v->detail_notes_box,"calendar-detail-box");
        gtk_box_append(GTK_BOX(v->detail_notes_box),label("Notes","dim-label"));
        v->detail_notes=label("",NULL);
        gtk_label_set_selectable(GTK_LABEL(v->detail_notes),TRUE);
        gtk_box_append(GTK_BOX(v->detail_notes_box),v->detail_notes);
        gtk_widget_set_visible(v->detail_notes_box,FALSE);
        gtk_box_append(GTK_BOX(v->detail_card),v->detail_notes_box);
        gtk_box_append(GTK_BOX(v->browse_box),v->detail_card);

        v->editor_box=gtk_box_new(GTK_ORIENTATION_VERTICAL,10);
        gtk_widget_set_visible(v->editor_box,FALSE);
        gtk_box_append(GTK_BOX(right),v->editor_box);
    } else {
        v->editor_box=right;
    }

    v->heading=label(manager ? "Reminder details" : "New event","title-2");
    gtk_box_append(GTK_BOX(v->editor_box),v->heading);
    v->intro=label(manager ? "Select a reminder to view or edit it, or create a new one." : "","dim-label");
    gtk_box_append(GTK_BOX(v->editor_box),v->intro);

    if (manager) {
        GtkWidget *toolbar=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
        v->toolbar=toolbar;
        v->details=button(v,"Re_load",LC_DETAILS,NULL);
        v->edit=button(v,"_Edit reminder",LC_EDIT,NULL);
        v->link_button=button(v,"_Reminder settings",LC_LINK,NULL);
        gtk_widget_set_visible(v->link_button,FALSE);
        gtk_box_append(GTK_BOX(toolbar),v->edit);
        gtk_box_append(GTK_BOX(toolbar),v->link_button);
        gtk_box_append(GTK_BOX(toolbar),v->details);
        gtk_box_append(GTK_BOX(v->editor_box),toolbar);

        GtkWidget *actions=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
        v->actions=actions;
        v->global_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
        v->global_state=label("Local delivery status unavailable","dim-label");
        gtk_widget_set_hexpand(v->global_state,TRUE);
        v->pause_all=button(v,"Pause _all",LC_PAUSE_ALL,NULL);
        v->resume_all=button(v,"Resume a_ll",LC_RESUME_ALL,NULL);
        gtk_box_append(GTK_BOX(v->global_row),v->global_state);
        gtk_box_append(GTK_BOX(v->global_row),v->pause_all);
        gtk_box_append(GTK_BOX(v->global_row),v->resume_all);
        gtk_box_append(GTK_BOX(actions),v->global_row);
        GtkWidget *row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
        v->pause=button(v,"_Pause",LC_PAUSE,NULL);
        v->resume=button(v,"_Resume",LC_RESUME,NULL);
        v->complete=button(v,"_Complete",LC_COMPLETE,NULL);
        v->cancel=button(v,"_Cancel reminder",LC_CANCEL,NULL);
        gtk_box_append(GTK_BOX(row),v->pause);
        gtk_box_append(GTK_BOX(row),v->resume);
        gtk_box_append(GTK_BOX(row),v->complete);
        gtk_box_append(GTK_BOX(row),v->cancel);
        gtk_box_append(GTK_BOX(actions),row);
        v->bulk=button(v,"_Archive reviewed reminders",LC_BULK,"destructive-action");
        gtk_widget_set_tooltip_text(v->bulk,"Archive every eligible reminder in this reviewed category, regardless of search.");
        gtk_widget_set_visible(v->bulk,FALSE);
        gtk_box_append(GTK_BOX(actions),v->bulk);
        gtk_box_append(GTK_BOX(v->editor_box),actions);
    }

    v->title_block=gtk_box_new(GTK_ORIENTATION_VERTICAL,4);
    GtkWidget *title_label=gtk_label_new_with_mnemonic("_Title");
    gtk_label_set_xalign(GTK_LABEL(title_label),0);
    v->title=gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(v->title),4096);
    gtk_entry_set_placeholder_text(GTK_ENTRY(v->title),"Enter a title");
    gtk_label_set_mnemonic_widget(GTK_LABEL(title_label),v->title);
    gtk_box_append(GTK_BOX(v->title_block),title_label);
    gtk_box_append(GTK_BOX(v->title_block),v->title);
    gtk_box_append(GTK_BOX(v->editor_box),v->title_block);

    if (manager) {
        v->form=gtk_grid_new();
        gtk_grid_set_row_spacing(GTK_GRID(v->form),8);
        gtk_grid_set_column_spacing(GTK_GRID(v->form),12);
        v->civil=gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(v->civil),19);
        gtk_entry_set_placeholder_text(GTK_ENTRY(v->civil),"YYYY-MM-DDTHH:MM:SS");
        v->zone=gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(v->zone),128);
        gtk_entry_set_placeholder_text(GTK_ENTRY(v->zone),"Europe/Stockholm");
        v->offset=gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(v->offset),9);
        gtk_entry_set_placeholder_text(GTK_ENTRY(v->offset),"+HH:MM (optional)");
        gtk_widget_set_tooltip_text(v->offset,
            "For an ambiguous local time, choose the actual UTC offset. An invalid or nonexistent time is refused.");
        v->lead=gtk_drop_down_new(NULL,NULL);
        v->recurrence=gtk_drop_down_new(NULL,NULL);
        v->urgency=gtk_drop_down_new(NULL,NULL);
        GtkWidget *fields[]={v->civil,v->zone,v->offset,v->lead,v->recurrence,v->urgency};
        const char *labels[]={"_Due date and time","Time _zone","UTC o_ffset","_Notify","_Repeat","_Urgency"};
        for (int i=0;i<6;++i) {
            GtkWidget *field_label=gtk_label_new_with_mnemonic(labels[i]);
            gtk_label_set_xalign(GTK_LABEL(field_label),0);
            gtk_label_set_mnemonic_widget(GTK_LABEL(field_label),fields[i]);
            gtk_widget_set_hexpand(fields[i],TRUE);
            gtk_grid_attach(GTK_GRID(v->form),field_label,0,i,1,1);
            gtk_grid_attach(GTK_GRID(v->form),fields[i],1,i,1,1);
        }
        v->sound=gtk_check_button_new_with_mnemonic("Play _sound");
        v->allow_dnd=gtk_check_button_new_with_mnemonic("Allow during Do not dis_turb");
        v->paused=gtk_check_button_new_with_mnemonic("Start _paused");
        gtk_grid_attach(GTK_GRID(v->form),v->sound,0,6,2,1);
        gtk_grid_attach(GTK_GRID(v->form),v->allow_dnd,0,7,2,1);
        gtk_grid_attach(GTK_GRID(v->form),v->paused,0,8,2,1);
        gtk_box_append(GTK_BOX(v->editor_box),v->form);
        for (int i=0;i<3;++i)
            g_signal_connect(fields[i],"changed",G_CALLBACK(text_changed),v);
        for (int i=3;i<6;++i)
            g_signal_connect(fields[i],"notify::selected",G_CALLBACK(form_choice_changed),v);
        g_signal_connect(v->sound,"toggled",G_CALLBACK(text_changed),v);
        g_signal_connect(v->allow_dnd,"toggled",G_CALLBACK(text_changed),v);
        g_signal_connect(v->paused,"toggled",G_CALLBACK(text_changed),v);
    } else {
        v->remote_form=gtk_grid_new();
        gtk_grid_set_row_spacing(GTK_GRID(v->remote_form),8);
        gtk_grid_set_column_spacing(GTK_GRID(v->remote_form),12);
        v->collection=gtk_drop_down_new(NULL,NULL);
        gtk_drop_down_set_enable_search(GTK_DROP_DOWN(v->collection),FALSE);
        v->start=gtk_entry_new(); v->finish=gtk_entry_new(); v->due=gtk_entry_new();
        v->remote_zone=gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(v->remote_zone),128);
        gtk_entry_set_placeholder_text(GTK_ENTRY(v->remote_zone),"Europe/Stockholm");
        gtk_widget_set_tooltip_text(v->remote_zone,
            "IANA time zone used for event/task times and reminders (independent of reminders).");
        v->location=gtk_entry_new();
        gtk_entry_set_max_length(GTK_ENTRY(v->location),4096);
        gtk_entry_set_placeholder_text(GTK_ENTRY(v->location),"Optional");
        const char *repeat_options[]={"Does not repeat","Daily","Weekly","Monthly","Yearly",NULL};
        v->remote_recurrence=gtk_drop_down_new_from_strings(repeat_options);
        gtk_drop_down_set_enable_search(GTK_DROP_DOWN(v->remote_recurrence),FALSE);

        /* Row 0: Calendar */
        v->collection_label=gtk_label_new_with_mnemonic("_Calendar");
        gtk_label_set_xalign(GTK_LABEL(v->collection_label),0);
        gtk_label_set_mnemonic_widget(GTK_LABEL(v->collection_label),v->collection);
        gtk_widget_set_hexpand(v->collection,TRUE);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->collection_label,0,0,1,1);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->collection,1,0,1,1);
        g_signal_connect(v->collection,"notify::selected",G_CALLBACK(form_choice_changed),v);

        /* Rows 1..3: Starts, Ends (events), Due (tasks explicit-due) */
        GtkWidget *sched_entries[]={v->start,v->finish,v->due};
        const char *sched_labels[]={"_Starts","_Ends","_Due"};
        for (int i=0;i<3;++i) {
            GtkWidget *fl=gtk_label_new_with_mnemonic(sched_labels[i]);
            gtk_label_set_xalign(GTK_LABEL(fl),0);
            gtk_label_set_mnemonic_widget(GTK_LABEL(fl),sched_entries[i]);
            gtk_entry_set_max_length(GTK_ENTRY(sched_entries[i]),20);
            gtk_entry_set_placeholder_text(GTK_ENTRY(sched_entries[i]),"YYYY-MM-DD HH:MM or date");
            gtk_widget_set_tooltip_text(sched_entries[i],
                "Date (YYYY-MM-DD), time in the selected time zone (YYYY-MM-DD HH:MM), or UTC (…Z)");
            GtkWidget *ctrl=schedule_control(v,sched_entries[i],i==0);
            gtk_grid_attach(GTK_GRID(v->remote_form),fl,0,i+1,1,1);
            gtk_grid_attach(GTK_GRID(v->remote_form),ctrl,1,i+1,1,1);
            if (i==1) { v->finish_label=fl; v->finish_control=ctrl; }
            if (i==2) { v->due_label=fl; v->due_control=ctrl; }
            g_signal_connect(sched_entries[i],"changed",G_CALLBACK(text_changed),v);
        }

        /* Row 4: Task duration + quick presets */
        v->duration_label=gtk_label_new_with_mnemonic("Task _length");
        gtk_label_set_xalign(GTK_LABEL(v->duration_label),0);
        v->duration=gtk_spin_button_new_with_range(1,10080,1);
        gtk_spin_button_set_numeric(GTK_SPIN_BUTTON(v->duration),TRUE);
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(v->duration),25);
        gtk_widget_set_tooltip_text(v->duration,"Duration in minutes (1 to 10080).");
        gtk_label_set_mnemonic_widget(GTK_LABEL(v->duration_label),v->duration);
        v->duration_control=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
        GtkWidget *duration_value=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6);
        gtk_box_append(GTK_BOX(duration_value),v->duration);
        gtk_box_append(GTK_BOX(duration_value),label("minutes","dim-label"));
        gtk_box_append(GTK_BOX(v->duration_control),duration_value);
        GtkWidget *presets=gtk_flow_box_new();
        gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(presets),GTK_SELECTION_NONE);
        gtk_flow_box_set_min_children_per_line(GTK_FLOW_BOX(presets),2);
        gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(presets),6);
        gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(presets),4);
        gtk_flow_box_set_row_spacing(GTK_FLOW_BOX(presets),4);
        const int minutes[]={5,10,15,25,30,60};
        for (size_t i=0;i<sizeof minutes/sizeof minutes[0];++i) {
            char caption[16];
            g_snprintf(caption,sizeof caption,"%d min",minutes[i]);
            GtkWidget *preset=gtk_button_new_with_label(caption);
            g_object_set_data(G_OBJECT(preset),"lc-duration-minutes",GINT_TO_POINTER(minutes[i]));
            g_signal_connect(preset,"clicked",G_CALLBACK(duration_preset),v);
            gtk_flow_box_insert(GTK_FLOW_BOX(presets),preset,-1);
        }
        gtk_box_append(GTK_BOX(v->duration_control),presets);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->duration_label,0,4,1,1);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->duration_control,1,4,1,1);
        g_signal_connect(v->duration,"value-changed",G_CALLBACK(text_changed),v);

        /* Row 5: Time zone — always visible & sensitive regardless of reminders */
        GtkWidget *zone_label=gtk_label_new_with_mnemonic("Time _zone");
        gtk_label_set_xalign(GTK_LABEL(zone_label),0);
        gtk_label_set_mnemonic_widget(GTK_LABEL(zone_label),v->remote_zone);
        gtk_widget_set_hexpand(v->remote_zone,TRUE);
        gtk_grid_attach(GTK_GRID(v->remote_form),zone_label,0,5,1,1);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->remote_zone,1,5,1,1);
        g_signal_connect(v->remote_zone,"changed",G_CALLBACK(remote_zone_changed),v);

        /* Row 6: Location */
        GtkWidget *loc_label=gtk_label_new_with_mnemonic("_Location");
        gtk_label_set_xalign(GTK_LABEL(loc_label),0);
        gtk_label_set_mnemonic_widget(GTK_LABEL(loc_label),v->location);
        gtk_widget_set_hexpand(v->location,TRUE);
        gtk_grid_attach(GTK_GRID(v->remote_form),loc_label,0,6,1,1);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->location,1,6,1,1);
        g_signal_connect(v->location,"changed",G_CALLBACK(text_changed),v);

        /* Row 7: Repeat */
        GtkWidget *rep_label=gtk_label_new_with_mnemonic("_Repeat");
        gtk_label_set_xalign(GTK_LABEL(rep_label),0);
        gtk_label_set_mnemonic_widget(GTK_LABEL(rep_label),v->remote_recurrence);
        gtk_widget_set_hexpand(v->remote_recurrence,TRUE);
        gtk_grid_attach(GTK_GRID(v->remote_form),rep_label,0,7,1,1);
        gtk_grid_attach(GTK_GRID(v->remote_form),v->remote_recurrence,1,7,1,1);
        g_signal_connect(v->remote_recurrence,"notify::selected",G_CALLBACK(form_choice_changed),v);

        gtk_box_append(GTK_BOX(v->editor_box),v->remote_form);
    }

    v->link_form=gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(v->link_form),8);
    gtk_grid_set_column_spacing(GTK_GRID(v->link_form),12);
    v->link_zone=gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(v->link_zone),128);
    gtk_entry_set_placeholder_text(GTK_ENTRY(v->link_zone),"Europe/Stockholm");
    v->link_desktop=gtk_drop_down_new(NULL,NULL);
    v->link_desktop_repeat=gtk_drop_down_new(NULL,NULL);
    v->link_phone=gtk_drop_down_new(NULL,NULL);
    v->link_repeat=gtk_drop_down_new(NULL,NULL);
    v->link_urgency=gtk_drop_down_new(NULL,NULL);
    GtkWidget *link_fields[]={v->link_zone,v->link_desktop,v->link_desktop_repeat,v->link_phone,v->link_repeat,v->link_urgency};
    GtkWidget *channels=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,18);
    v->link_desktop_on=gtk_check_button_new_with_mnemonic("_Local");
    v->link_phone_on=gtk_check_button_new_with_mnemonic("_Phone");
    gtk_widget_set_tooltip_text(v->link_desktop_on,"Notify on this desktop");
    gtk_widget_set_tooltip_text(v->link_phone_on,"Notify via Telegram or ntfy");
    gtk_box_append(GTK_BOX(channels),v->link_desktop_on);
    gtk_box_append(GTK_BOX(channels),v->link_phone_on);
    gtk_grid_attach(GTK_GRID(v->link_form),label("Remind me on",NULL),0,0,1,1);
    gtk_grid_attach(GTK_GRID(v->link_form),channels,1,0,1,1);
    const char *link_labels[]={"Time _zone","_Local lead","Local _repeat","Phone _lead","Phone repea_t","_Urgency"};
    for (int i=0;i<6;++i) {
        GtkWidget *field_label=gtk_label_new_with_mnemonic(link_labels[i]);
        gtk_label_set_xalign(GTK_LABEL(field_label),0);
        gtk_label_set_mnemonic_widget(GTK_LABEL(field_label),link_fields[i]);
        gtk_widget_set_hexpand(link_fields[i],TRUE);
        gtk_grid_attach(GTK_GRID(v->link_form),field_label,0,i+1,1,1);
        gtk_grid_attach(GTK_GRID(v->link_form),link_fields[i],1,i+1,1,1);
        if (i==0) {
            v->link_zone_label=field_label;
            g_signal_connect(link_fields[i],"changed",G_CALLBACK(text_changed),v);
        } else {
            g_signal_connect(link_fields[i],"notify::selected",G_CALLBACK(form_choice_changed),v);
        }
    }
    v->link_sound=gtk_check_button_new_with_mnemonic("Play _sound locally");
    v->link_dnd=gtk_check_button_new_with_mnemonic("Allow local alerts during _do not disturb");
    GtkWidget *checks[]={v->link_sound,v->link_dnd};
    for (int i=0;i<2;++i) {
        gtk_grid_attach(GTK_GRID(v->link_form),checks[i],1,7+i,1,1);
        g_signal_connect(checks[i],"toggled",G_CALLBACK(text_changed),v);
    }
    g_signal_connect(v->link_desktop_on,"toggled",G_CALLBACK(link_channel_changed),v);
    g_signal_connect(v->link_phone_on,"toggled",G_CALLBACK(link_channel_changed),v);
    link_channel_sensitivity(v);

    v->desc_block=gtk_box_new(GTK_ORIENTATION_VERTICAL,4);
    GtkWidget *desc_label=gtk_label_new_with_mnemonic(manager ? "D_escription" : "_Notes");
    gtk_label_set_xalign(GTK_LABEL(desc_label),0);
    v->description=gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(v->description),GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(v->description),8);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(v->description),8);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(v->description),8);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(v->description),8);
    gtk_label_set_mnemonic_widget(GTK_LABEL(desc_label),v->description);
    gtk_box_append(GTK_BOX(v->desc_block),desc_label);
    GtkWidget *desc_scroll=gtk_scrolled_window_new();
    gtk_widget_set_vexpand(desc_scroll,TRUE);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(desc_scroll),manager ? 140 : 96);
    gtk_widget_add_css_class(desc_scroll,"calendar-card");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(desc_scroll),v->description);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(desc_scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_box_append(GTK_BOX(v->desc_block),desc_scroll);
    gtk_box_append(GTK_BOX(v->editor_box),v->desc_block);

    if (!manager) {
        v->link_expander=gtk_expander_new("Reminders (optional)");
        gtk_widget_set_margin_top(v->link_form,6);
        gtk_expander_set_child(GTK_EXPANDER(v->link_expander),v->link_form);
        gtk_widget_set_visible(v->link_expander,FALSE);
        gtk_box_append(GTK_BOX(v->editor_box),v->link_expander);
    } else {
        gtk_widget_set_visible(v->link_form,FALSE);
        gtk_box_append(GTK_BOX(v->editor_box),v->link_form);
    }

    GtkWidget *footer=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    v->save=button(v,"_Save changes",LC_SAVE,"suggested-action");
    v->discard=button(v,manager ? "_Discard changes" : "_Cancel",LC_DISCARD,NULL);
    gtk_box_append(GTK_BOX(footer),v->save);
    gtk_box_append(GTK_BOX(footer),v->discard);
    gtk_box_append(GTK_BOX(v->editor_box),footer);

    v->review=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    v->confirm=button(v,"_Confirm",LC_CONFIRM,"destructive-action");
    v->abort=button(v,"_Go back",LC_ABORT,NULL);
    gtk_box_append(GTK_BOX(v->review),v->confirm);
    gtk_box_append(GTK_BOX(v->review),v->abort);
    gtk_widget_set_visible(v->review,FALSE);
    gtk_box_append(GTK_BOX(right),v->review);

    v->recover=button(v,"Check _outcome",LC_RECOVER,NULL);
    gtk_widget_set_halign(v->recover,GTK_ALIGN_START);
    gtk_widget_set_visible(v->recover,FALSE);
    gtk_box_append(GTK_BOX(right),v->recover);

    GtkWidget *status_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);
    gtk_widget_add_css_class(status_row,"calendar-status");
    v->spinner=gtk_spinner_new();
    v->status=label("Loading…","dim-label");
    gtk_widget_set_hexpand(v->status,TRUE);
    gtk_box_append(GTK_BOX(status_row),v->spinner);
    gtk_box_append(GTK_BOX(status_row),v->status);
    gtk_box_append(GTK_BOX(root),status_row);

    g_signal_connect(v->filtered,"items-changed",G_CALLBACK(count_changed),v);
    count_changed(G_LIST_MODEL(v->filtered),0,0,0,v);
    g_signal_connect(v->search,"search-changed",G_CALLBACK(search_changed),v);
    g_signal_connect(v->scope,"notify::selected",G_CALLBACK(scope_changed),v);
    g_signal_connect(v->selection,"notify::selected-item",G_CALLBACK(selected),v);
    g_signal_connect(v->title,"changed",G_CALLBACK(text_changed),v);
    g_signal_connect(gtk_text_view_get_buffer(GTK_TEXT_VIEW(v->description)),"changed",
                     G_CALLBACK(text_changed),v);
    g_signal_connect(v->window,"close-request",G_CALLBACK(closing),v);
    v->syncing=0;
    lc_gtk_controls(v,0,0,0,0,0,0,0,0);
    lc_gtk_lifecycle(v,0,0,0,0,0);
    lc_gtk_global_pause(v,0,0,0,0);
    lc_gtk_form_mode(v,0,0,0);
    lc_gtk_remote_form_mode(v,0,1,0,0);
    return v;
}

void lc_gtk_startup(void *view,const char *message) {
    struct view *v=view;
    if (!v || !message) return;
    gtk_label_set_text(GTK_LABEL(v->startup_label),message);
    gtk_spinner_start(GTK_SPINNER(v->startup_spinner));
    gtk_stack_set_visible_child(GTK_STACK(v->startup_stack),v->startup_page);
}
void lc_gtk_ready(void *view) {
    struct view *v=view;
    if (!v || gtk_stack_get_visible_child(GTK_STACK(v->startup_stack))!=v->startup_page) return;
    gtk_spinner_stop(GTK_SPINNER(v->startup_spinner));
    gtk_stack_set_visible_child(GTK_STACK(v->startup_stack),v->startup_content);
}
void lc_gtk_destroy(void *view) {
    struct view *v=view;
    if (v) gtk_window_destroy(GTK_WINDOW(v->window));
}
void lc_gtk_present(void *view) {
    struct view *v=view;
    if (v) gtk_window_present(GTK_WINDOW(v->window));
}
void lc_gtk_rows(void *view,const struct lc_gtk_row *rows,size_t count,
                 const char *selection) {
    struct view *v=view;
    if (!v || count>500 || (count && !rows)) return;
    v->syncing=1;
    GListModel *model=G_LIST_MODEL(v->store);
    guint previous=g_list_model_get_n_items(model);
    guint next=(guint)count;
    guint prefix=0,suffix=0;
    while (prefix<previous && prefix<next &&
           row_equals(model,prefix,&rows[prefix])) ++prefix;
    while (suffix<previous-prefix && suffix<next-prefix &&
           row_equals(model,previous-1-suffix,&rows[next-1-suffix])) ++suffix;
    guint removed=previous-prefix-suffix,added=next-prefix-suffix;
    /* Preserve unchanged row objects and their folded search strings.
     * An identical refresh needs no model mutation or factory rebinding. */
    if (removed || added) {
        gpointer *items=added ? g_new(gpointer,added) : NULL;
        for (guint i=0;i<added;++i) items[i]=row_new(&rows[prefix+i]);
        g_list_store_splice(v->store,prefix,removed,items,added);
        for (guint i=0;i<added;++i) g_object_unref(items[i]);
        g_free(items);
    }
    guint index=GTK_INVALID_LIST_POSITION;
    if (selection && *selection) {
        guint n=g_list_model_get_n_items(G_LIST_MODEL(v->filtered));
        for (guint i=0;i<n;++i) {
            CalendarRow *row=g_list_model_get_item(G_LIST_MODEL(v->filtered),i);
            int found=row && !strcmp(row->token,selection);
            if (row) g_object_unref(row);
            if (found) { index=i; break; }
        }
    }
    gtk_single_selection_set_selected(v->selection,index);
    v->syncing=0;
    /* If a filter hid the previous token, tell the controller that no row
     * is visible. The controller preserves any open draft independently. */
    if (selection && *selection && index==GTK_INVALID_LIST_POSITION)
        emit(v,LC_SELECT,"");
}
void lc_gtk_scope(void *view,unsigned index) {
    struct view *v=view;
    if (!v) return;
    v->syncing=1;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->scope),index);
    if (!v->manager) {
        v->event_scope=(index==0);
        gtk_window_set_title(GTK_WINDOW(v->window),index==0 ? "Events — Calendar" : "Tasks — Calendar");
        g_object_set(v->search,"placeholder-text",index==0 ? "Search events" : "Search tasks",NULL);
    }
    v->syncing=0;
}
void lc_gtk_source(void *view,unsigned index) {
    struct view *v=view;
    if (!v || !v->source || index>1) return;
    v->syncing=1;
    v->source_index=(int)index;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->source),index);
    gtk_widget_set_tooltip_text(v->source,index==1 ?
        "Local calendar (Calix events / device tasks)" :
        "Online · Fruux CalDAV account");
    v->syncing=0;
}
void lc_gtk_fields(void *view,const char *title,const char *description) {
    struct view *v=view;
    if (!v) return;
    v->syncing=1;
    gtk_editable_set_text(GTK_EDITABLE(v->title),title ? title : "");
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(v->description)),
                             description ? description : "",-1);
    v->syncing=0;
}
void lc_gtk_focus_title(void *view) {
    struct view *v=view;
    if (!v || !v->title || !gtk_editable_get_editable(GTK_EDITABLE(v->title))) return;
    gtk_widget_grab_focus(v->title);
}
static void set_meta(GtkWidget *row,GtkWidget *val,const char *text) {
    int present=text && *text;
    gtk_widget_set_visible(row,present);
    if (present) gtk_label_set_text(GTK_LABEL(val),text);
}
void lc_gtk_detail_view(void *view,int has_item,const char *title,
                        const char *schedule,const char *location,
                        const char *repeat_text,const char *reminders,
                        const char *description,const char *empty_heading,
                        const char *empty_body,int can_create,int show_retry) {
    struct view *v=view;
    if (!v || v->manager || !v->empty_detail || !v->detail_card) return;
    gtk_widget_set_visible(v->empty_detail,!has_item);
    gtk_widget_set_visible(v->detail_card,has_item);
    if (has_item) {
        gtk_label_set_text(GTK_LABEL(v->detail_title),(title && *title) ? title : "(Untitled)");
        set_meta(v->detail_schedule_row,v->detail_schedule,schedule);
        set_meta(v->detail_location_row,v->detail_location,location);
        set_meta(v->detail_repeat_row,v->detail_repeat,repeat_text);
        set_meta(v->detail_reminders_row,v->detail_reminders,reminders);
        int has_notes=description && *description;
        gtk_widget_set_visible(v->detail_notes_box,has_notes);
        if (has_notes) gtk_label_set_text(GTK_LABEL(v->detail_notes),description);
    } else {
        gtk_label_set_text(GTK_LABEL(v->empty_heading),empty_heading ? empty_heading : "");
        gtk_label_set_text(GTK_LABEL(v->empty_body),empty_body ? empty_body : "");
        gtk_widget_set_visible(v->empty_new_btn,can_create);
        gtk_widget_set_sensitive(v->empty_new_btn,can_create);
        gtk_button_set_label(GTK_BUTTON(v->empty_new_btn),v->event_scope ? "_New event" : "_New task");
        gtk_widget_set_visible(v->empty_retry_btn,show_retry);
        gtk_widget_set_sensitive(v->empty_retry_btn,show_retry);
        gtk_widget_set_visible(v->empty_local_btn,show_retry && v->source_index==0);
        gtk_widget_set_sensitive(v->empty_local_btn,show_retry && v->source_index==0);
    }
}
const char *lc_gtk_title(void *view) {
    struct view *v=view;
    return v ? gtk_editable_get_text(GTK_EDITABLE(v->title)) : "";
}
char *lc_gtk_description(void *view) {
    struct view *v=view;
    if (!v) return NULL;
    GtkTextBuffer *buffer=gtk_text_view_get_buffer(GTK_TEXT_VIEW(v->description));
    GtkTextIter start,end;
    gtk_text_buffer_get_bounds(buffer,&start,&end);
    /* Bound memory before copying an arbitrarily large paste into Nim. */
    if (gtk_text_buffer_get_char_count(buffer)>16384) return NULL;
    return gtk_text_buffer_get_text(buffer,&start,&end,FALSE);
}
void lc_gtk_free(char *value) { g_free(value); }
void lc_gtk_status(void *view,const char *message,int busy) {
    struct view *v=view;
    if (!v) return;
    gtk_label_set_text(GTK_LABEL(v->status),message ? message : "");
    if (busy) gtk_spinner_start(GTK_SPINNER(v->spinner));
    else gtk_spinner_stop(GTK_SPINNER(v->spinner));
}
void lc_gtk_source_sensitive(void *view,int enabled) {
    struct view *v=view;
    if (v && v->source) gtk_widget_set_sensitive(v->source,enabled);
}
void lc_gtk_controls(void *view,int navigate,int refresh,int details,int edit,
                     int fields,int save,int discard,int recover) {
    struct view *v=view;
    if (!v) return;
    v->fields_editable=fields;
    gtk_widget_set_sensitive(v->scope,navigate);
    if (v->local_filter) gtk_widget_set_sensitive(v->local_filter,navigate);
    gtk_widget_set_sensitive(v->search,navigate);
    gtk_widget_set_sensitive(v->list,navigate);
    gtk_widget_set_sensitive(v->refresh,refresh);
    gtk_widget_set_sensitive(v->extension,navigate);
    gtk_widget_set_sensitive(v->details,details);
    gtk_widget_set_sensitive(v->edit,edit);
    if (!v->manager) {
        gtk_widget_set_visible(v->edit,edit);
        gtk_widget_set_visible(v->details,details && !edit && !v->fields_editable);
    }
    gtk_editable_set_editable(GTK_EDITABLE(v->title),fields);
    gtk_entry_set_placeholder_text(GTK_ENTRY(v->title),fields ? "Enter a title" : "Select an item or click New");
    gtk_text_view_set_editable(GTK_TEXT_VIEW(v->description),fields);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(v->description),fields);
    gtk_widget_set_sensitive(v->save,save);
    gtk_widget_set_sensitive(v->discard,discard);
    gtk_widget_set_sensitive(v->recover,recover);
    gtk_widget_set_visible(v->recover,recover);
    gtk_widget_set_visible(v->save,fields || save || discard);
    gtk_widget_set_visible(v->discard,fields || save || discard);
    update_calendar_pane(v);
}
void lc_gtk_lifecycle(void *view,int pause,int resume,int complete,int cancel,int confirm) {
    struct view *v=view;
    if (!v || !v->complete) return;
    if (v->pause) gtk_widget_set_sensitive(v->pause,pause);
    if (v->resume) gtk_widget_set_sensitive(v->resume,resume);
    gtk_widget_set_sensitive(v->complete,complete);
    gtk_widget_set_sensitive(v->cancel,cancel);
    if (!v->manager) {
        gtk_widget_set_visible(v->complete,!v->event_scope && complete);
        gtk_widget_set_visible(v->cancel,cancel);
    }
    gtk_widget_set_visible(v->review,confirm);
}
void lc_gtk_bulk(void *view,int visible,int enabled) {
    struct view *v=view;
    if (!v || !v->bulk) return;
    gtk_widget_set_visible(v->bulk,visible);
    gtk_widget_set_sensitive(v->bulk,enabled);
}
void lc_gtk_global_pause(void *view,int visible,int known,int paused,int enabled) {
    struct view *v=view;
    if (!v || !v->global_row) return;
    gtk_widget_set_visible(v->global_row,visible);
    gtk_label_set_text(GTK_LABEL(v->global_state),v->phone_scope ?
        (!known ? "Phone delivery status unavailable" : paused ? "Phone delivery paused globally" : "Phone delivery enabled") :
        (!known ? "Local delivery status unavailable" : paused ? "Local delivery paused globally" : "Local delivery enabled"));
    gtk_widget_set_sensitive(v->pause_all,known && enabled && !paused);
    gtk_widget_set_sensitive(v->resume_all,known && enabled && paused);
}
void lc_gtk_phone_scope(void *view,int phone) {
    struct view *v=view;
    if (!v || !v->global_row) return;
    v->phone_scope=phone;
    gtk_widget_set_visible(v->pause,!phone);
    gtk_widget_set_visible(v->resume,!phone);
    gtk_widget_set_visible(v->complete,!phone);
    gtk_widget_set_visible(v->cancel,!phone);
    gtk_widget_set_visible(v->edit,!phone);
    gtk_button_set_label(GTK_BUTTON(v->pause_all),phone ? "Pause _phone" : "Pause _all");
    gtk_button_set_label(GTK_BUTTON(v->resume_all),phone ? "Resume _phone" : "Resume a_ll");
}
void lc_gtk_local_filter(void *view,unsigned index,int visible) {
    struct view *v=view;
    if (!v || !v->local_filter) return;
    v->syncing=1;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->local_filter),index);
    gtk_widget_set_visible(v->local_filter,visible);
    v->syncing=0;
}
static void form_model(GtkWidget *widget,const char *const *labels) {
    /* The Nim-owned vector is borrowed; GTK copies each string. */
    GtkStringList *model=gtk_string_list_new(labels);
    gtk_drop_down_set_model(GTK_DROP_DOWN(widget),G_LIST_MODEL(model));
    g_object_unref(model);
}
void lc_gtk_link_options(void *view,const char *const *desktop,const char *const *phone,
                         const char *const *repeat,const char *const *urgency) {
    struct view *v=view;
    if (!v || !v->link_form || !desktop || !phone || !repeat || !urgency) return;
    v->syncing=1;
    form_model(v->link_desktop,desktop); form_model(v->link_desktop_repeat,repeat);
    form_model(v->link_phone,phone);
    form_model(v->link_repeat,repeat); form_model(v->link_urgency,urgency);
    v->syncing=0;
}
void lc_gtk_link_load(void *view,const struct lc_gtk_link_fields *fields) {
    struct view *v=view;
    if (!v || !fields || !fields->zone) return;
    v->syncing=1;
    gtk_editable_set_text(GTK_EDITABLE(v->link_zone),fields->zone);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->link_desktop),fields->desktop_lead);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->link_desktop_repeat),fields->desktop_repeat);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->link_phone),fields->phone_lead);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->link_repeat),fields->phone_repeat);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->link_urgency),fields->urgency);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->link_desktop_on),fields->desktop_enabled);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->link_phone_on),fields->phone_enabled);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->link_sound),fields->sound);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->link_dnd),fields->allow_dnd);
    link_channel_sensitivity(v);
    if (v->link_expander) {
        gtk_expander_set_expanded(GTK_EXPANDER(v->link_expander),
            fields->desktop_enabled || fields->phone_enabled || v->link_mode==1);
    }
    v->syncing=0;
}
int lc_gtk_link_read(void *view,struct lc_gtk_link_fields *fields) {
    struct view *v=view;
    if (!v || !fields) return 0;
    fields->zone=(v->link_mode==2 && v->remote_zone) ?
        gtk_editable_get_text(GTK_EDITABLE(v->remote_zone)) :
        gtk_editable_get_text(GTK_EDITABLE(v->link_zone));
    fields->desktop_lead=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->link_desktop));
    fields->desktop_repeat=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->link_desktop_repeat));
    fields->phone_lead=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->link_phone));
    fields->phone_repeat=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->link_repeat));
    fields->urgency=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->link_urgency));
    fields->desktop_enabled=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_desktop_on));
    fields->phone_enabled=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_phone_on));
    fields->sound=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_sound));
    fields->allow_dnd=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->link_dnd));
    return 1;
}
void lc_gtk_link_mode(void *view,int editing,int editable,int available) {
    struct view *v=view;
    if (!v) return;
    v->link_mode=editing;
    gtk_widget_set_visible(v->link_button,available);
    gtk_widget_set_sensitive(v->link_button,available);
    int show_zone=(editing!=2) || v->manager;
    if (v->link_zone_label) gtk_widget_set_visible(v->link_zone_label,show_zone);
    if (v->link_zone) gtk_widget_set_visible(v->link_zone,show_zone);
    if (v->link_expander) {
        gtk_widget_set_visible(v->link_expander,editing!=0);
        gtk_widget_set_sensitive(v->link_expander,editable);
        gtk_widget_set_visible(v->link_form,editing!=0);
        gtk_widget_set_sensitive(v->link_form,editable);
        if (editing==1) gtk_expander_set_expanded(GTK_EXPANDER(v->link_expander),TRUE);
    } else {
        gtk_widget_set_visible(v->link_form,editing!=0);
        gtk_widget_set_sensitive(v->link_form,editable);
    }
    if (editing==1) {
        if (v->manager) {
            gtk_widget_set_visible(v->toolbar,FALSE);
            gtk_widget_set_visible(v->actions,FALSE);
        }
        gtk_editable_set_editable(GTK_EDITABLE(v->title),FALSE);
        gtk_text_view_set_editable(GTK_TEXT_VIEW(v->description),FALSE);
        gtk_label_set_text(GTK_LABEL(v->heading),"Reminder settings");
        gtk_label_set_text(GTK_LABEL(v->intro),
            "Choose Local, Phone, or both. Clear both channels and save to turn reminders off.");
        gtk_button_set_label(GTK_BUTTON(v->save),"_Save reminders");
    }
    update_calendar_pane(v);
}
void lc_gtk_filter_options(void *view,const char *const *labels) {
    struct view *v=view;
    if (!v || !v->local_filter || !labels) return;
    v->syncing=1;
    form_model(v->local_filter,labels);
    v->syncing=0;
}
void lc_gtk_form_options(void *view,const char *const *leads,
                         const char *const *recurrences,const char *const *urgencies) {
    struct view *v=view;
    if (!v || !v->form || !leads || !recurrences || !urgencies) return;
    v->syncing=1;
    form_model(v->lead,leads);
    form_model(v->recurrence,recurrences);
    form_model(v->urgency,urgencies);
    v->syncing=0;
}
void lc_gtk_form_reset(void *view,const char *zone) {
    struct view *v=view;
    if (!v || !v->form || !zone) return;
    v->syncing=1;
    gtk_editable_set_text(GTK_EDITABLE(v->civil),"");
    gtk_editable_set_text(GTK_EDITABLE(v->zone),zone);
    gtk_editable_set_text(GTK_EDITABLE(v->offset),"");
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->lead),0);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->recurrence),0);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->urgency),1);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->sound),TRUE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->allow_dnd),FALSE);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->paused),FALSE);
    v->syncing=0;
}
void lc_gtk_form_mode(void *view,int mode,int editable,int create_allowed) {
    struct view *v=view;
    if (!v || !v->form || mode<0 || mode>2) return;
    gtk_widget_set_visible(v->form,mode!=0);
    gtk_widget_set_sensitive(v->form,editable);
    gtk_widget_set_sensitive(v->paused,mode==1 && editable);
    gtk_check_button_set_label(GTK_CHECK_BUTTON(v->paused),mode==2 ? "Individually paused" : "Start _paused");
    gtk_widget_set_visible(v->toolbar,mode==0);
    gtk_widget_set_visible(v->actions,mode==0);
    gtk_widget_set_sensitive(v->new_button,create_allowed);
    gtk_label_set_text(GTK_LABEL(v->heading),mode==1 ? "New reminder" :
        mode==2 ? "Edit reminder" : "Reminder details");
    gtk_label_set_text(GTK_LABEL(v->intro),mode==1 ?
        "Enter the due date and time in its named time zone." :
        mode==2 ?
        "Edit title, notes, or choose a new future schedule and confirm." :
        "Select a reminder to view or manage it.");
    gtk_button_set_label(GTK_BUTTON(v->edit),"_Edit reminder");
    gtk_button_set_label(GTK_BUTTON(v->save),mode==1 ? "_Create reminder" : "_Save changes");
}
void lc_gtk_form_load(void *view,const struct lc_gtk_form_fields *fields) {
    struct view *v=view;
    if (!v || !v->form || !fields || !fields->civil || !fields->zone || !fields->offset) return;
    v->syncing=1;
    gtk_editable_set_text(GTK_EDITABLE(v->civil),fields->civil);
    gtk_editable_set_text(GTK_EDITABLE(v->zone),fields->zone);
    gtk_editable_set_text(GTK_EDITABLE(v->offset),fields->offset);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->lead),fields->lead);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->recurrence),fields->recurrence);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->urgency),fields->urgency);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->sound),fields->sound);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->allow_dnd),fields->allow_dnd);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(v->paused),fields->paused);
    v->syncing=0;
}
int lc_gtk_form_read(void *view,struct lc_gtk_form_fields *fields) {
    struct view *v=view;
    if (!v || !v->form || !fields) return 0;
    fields->civil=gtk_editable_get_text(GTK_EDITABLE(v->civil));
    fields->zone=gtk_editable_get_text(GTK_EDITABLE(v->zone));
    fields->offset=gtk_editable_get_text(GTK_EDITABLE(v->offset));
    fields->lead=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->lead));
    fields->recurrence=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->recurrence));
    fields->urgency=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->urgency));
    fields->sound=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->sound));
    fields->allow_dnd=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->allow_dnd));
    fields->paused=gtk_check_button_get_active(GTK_CHECK_BUTTON(v->paused));
    return 1;
}
void lc_gtk_remote_reset(void *view,const char *const *labels,const char *zone) {
    struct view *v=view;
    if (!v || !v->remote_form || !labels) return;
    v->syncing=1;
    size_t count=0;
    while (count<=64 && labels[count]) ++count;
    if (count>64) { v->syncing=0; return; }
    if (count>1) {
        const char **choices=g_new(const char *,count+2);
        choices[0]="Choose a calendar…";
        for (size_t i=0;i<count;++i) choices[i+1]=labels[i];
        choices[count+1]=NULL;
        form_model(v->collection,choices);
        g_free(choices);
        v->collection_placeholder=1;
        gtk_drop_down_set_selected(GTK_DROP_DOWN(v->collection),0);
    } else {
        form_model(v->collection,labels);
        v->collection_placeholder=0;
        gtk_drop_down_set_selected(GTK_DROP_DOWN(v->collection),count==1 ? 0 : GTK_INVALID_LIST_POSITION);
    }
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->remote_recurrence),0);
    gtk_spin_button_set_range(GTK_SPIN_BUTTON(v->duration),1,10080);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(v->duration),25);
    gtk_editable_set_text(GTK_EDITABLE(v->location),"");
    gtk_editable_set_text(GTK_EDITABLE(v->start),"");
    gtk_editable_set_text(GTK_EDITABLE(v->finish),"");
    gtk_editable_set_text(GTK_EDITABLE(v->due),"");
    const char *z=(zone && *zone) ? zone : "Europe/Stockholm";
    gtk_editable_set_text(GTK_EDITABLE(v->remote_zone),z);
    if (v->link_zone) gtk_editable_set_text(GTK_EDITABLE(v->link_zone),z);
    v->syncing=0;
}
void lc_gtk_remote_load(void *view,const struct lc_gtk_remote_fields *fields) {
    struct view *v=view;
    if (!v || !v->remote_form || !fields) return;
    v->syncing=1;
    gtk_editable_set_text(GTK_EDITABLE(v->location),fields->location ? fields->location : "");
    gtk_editable_set_text(GTK_EDITABLE(v->start),fields->start ? fields->start : "");
    gtk_editable_set_text(GTK_EDITABLE(v->finish),fields->finish ? fields->finish : "");
    gtk_editable_set_text(GTK_EDITABLE(v->due),fields->due ? fields->due : "");
    if (fields->zone && *fields->zone) {
        gtk_editable_set_text(GTK_EDITABLE(v->remote_zone),fields->zone);
        if (v->link_zone) gtk_editable_set_text(GTK_EDITABLE(v->link_zone),fields->zone);
    }
    gtk_drop_down_set_selected(GTK_DROP_DOWN(v->remote_recurrence),fields->recurrence);
    gtk_spin_button_set_range(GTK_SPIN_BUTTON(v->duration),fields->duration==0 ? 0 : 1,10080);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(v->duration),fields->duration);
    v->syncing=0;
}
void lc_gtk_remote_form_mode(void *view,int mode,int event,int editable,int create_allowed) {
    struct view *v=view;
    if (!v || !v->remote_form) return;
    v->remote_mode=mode;
    v->event_scope=event;
    int creating=mode==1, editing=mode==2, opened=creating || editing;
    if (opened && !event) {
        int prev=v->syncing;
        v->syncing=1;
        gtk_spin_button_set_range(GTK_SPIN_BUTTON(v->duration),creating ? 1 : 0,10080);
        v->syncing=prev;
    }
    gtk_widget_set_visible(v->remote_form,opened);
    gtk_widget_set_visible(v->collection,creating);
    gtk_widget_set_visible(v->collection_label,creating);
    gtk_widget_set_sensitive(v->remote_form,editable);
    gtk_widget_set_visible(v->finish_control,event); gtk_widget_set_visible(v->finish_label,event);
    int explicit_due=!event && editing &&
        gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(v->duration))==0;
    gtk_widget_set_visible(v->due_control,explicit_due);
    gtk_widget_set_visible(v->due_label,explicit_due);
    gtk_widget_set_visible(v->duration_control,!event);
    gtk_widget_set_visible(v->duration_label,!event);
    gtk_widget_set_sensitive(v->new_button,create_allowed);
    gtk_button_set_label(GTK_BUTTON(v->new_button),event ? "_New event" : "_New task");
    if (v->link_mode!=1) {
        gtk_label_set_text(GTK_LABEL(v->heading),creating ? (event ? "New event" : "New task") :
            editing ? (event ? "Edit event" : "Edit task") : "Edit item");
        const char *source_name=(v->source_index==0) ? "Online · Fruux" : "Local";
        char intro_buf[160];
        if (creating) {
            g_snprintf(intro_buf,sizeof intro_buf,
                       event ? "Saving to %s. Times use the selected time zone." :
                               "Saving to %s. Start time uses the selected time zone.",
                       source_name);
        } else if (editing) {
            g_snprintf(intro_buf,sizeof intro_buf,
                       event ? "Times use the selected time zone. Repeating events edit the full series." :
                               "Start time uses the selected time zone. Set length to 0 to keep an explicit due date.");
        } else {
            g_snprintf(intro_buf,sizeof intro_buf,"Edit title and notes, then save.");
        }
        gtk_label_set_text(GTK_LABEL(v->intro),intro_buf);
        gtk_button_set_label(GTK_BUTTON(v->save),creating ? (event ? "_Create event" : "_Create task") : "_Save changes");
    }
    update_calendar_pane(v);
}
int lc_gtk_remote_form_read(void *view,struct lc_gtk_remote_fields *fields) {
    struct view *v=view;
    if (!v || !v->remote_form || !fields) return 0;
    guint sel=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->collection));
    if (v->collection_placeholder) {
        fields->collection=(sel==0 || sel==GTK_INVALID_LIST_POSITION) ? GTK_INVALID_LIST_POSITION : (sel-1);
    } else {
        fields->collection=sel;
    }
    fields->recurrence=gtk_drop_down_get_selected(GTK_DROP_DOWN(v->remote_recurrence));
    fields->location=gtk_editable_get_text(GTK_EDITABLE(v->location));
    fields->start=gtk_editable_get_text(GTK_EDITABLE(v->start));
    fields->finish=gtk_editable_get_text(GTK_EDITABLE(v->finish));
    fields->due=gtk_editable_get_text(GTK_EDITABLE(v->due));
    fields->zone=gtk_editable_get_text(GTK_EDITABLE(v->remote_zone));
    int syncing=v->syncing;
    v->syncing=1;
    gtk_spin_button_update(GTK_SPIN_BUTTON(v->duration));
    fields->duration=(unsigned)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(v->duration));
    v->syncing=syncing;
    return 1;
}
void lc_gtk_hold(void *app) { g_application_hold(G_APPLICATION(app)); }
void lc_gtk_release(void *app) { g_application_release(G_APPLICATION(app)); }
static int command_line(GApplication *app,GApplicationCommandLine *command,gpointer data) {
    struct app_callbacks *callbacks=data;
    int argc=0;
    char **argv=g_application_command_line_get_arguments(command,&argc);
    int status=callbacks->launch(app,argc,argv);
    g_strfreev(argv);
    return status;
}
static void activated(GApplication *app,gpointer data) {
    struct app_callbacks *callbacks=data;
    callbacks->launch(app,0,NULL);
}
static void removed(GtkApplication *app,GtkWindow *window,gpointer data) {
    (void)app;
    struct app_callbacks *callbacks=data;
    void *view=g_object_get_data(G_OBJECT(window),"lc-view");
    if (view) callbacks->removed(view);
}
int lc_gtk_run(const char *id,int argc,char **argv,lc_gtk_launch_cb launch,
               lc_gtk_removed_cb remove_cb) {
    if (!id || !launch || !remove_cb || argc<1 || !argv) return 64;
    GtkApplication *app=gtk_application_new(id,G_APPLICATION_HANDLES_COMMAND_LINE);
    if (!app) return 1;
    struct app_callbacks callbacks={launch,remove_cb};
    g_signal_connect(app,"command-line",G_CALLBACK(command_line),&callbacks);
    g_signal_connect(app,"activate",G_CALLBACK(activated),&callbacks);
    g_signal_connect(app,"window-removed",G_CALLBACK(removed),&callbacks);
    /* Do not silently run an independent primary when the session bus or
     * name registration is unavailable. The UI must have its session owner
     * before it may process activation or start coordinator operations. */
    GError *error=NULL;
    if (!g_application_register(G_APPLICATION(app),NULL,&error) ||
            !g_application_get_dbus_connection(G_APPLICATION(app))) {
        g_clear_error(&error);
        g_object_unref(app);
        return 1;
    }
    int result=g_application_run(G_APPLICATION(app),argc,argv);
    g_object_unref(app);
    return result;
}
int lc_gtk_id(char output[33]) {
    unsigned char bytes[16];
    size_t off=0;
    while (off<sizeof bytes) {
        ssize_t n=getrandom(bytes+off,sizeof bytes-off,GRND_NONBLOCK);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return 0;
        off+=(size_t)n;
    }
    const char hex[]="0123456789abcdef";
    for (size_t i=0;i<sizeof bytes;++i) {
        output[i*2]=hex[bytes[i]>>4]; output[i*2+1]=hex[bytes[i]&15];
    }
    output[32]='\0';
    return 1;
}

int lc_gtk_local_zone(char *output,size_t capacity) {
    if (!output || !capacity) return 0;
    GTimeZone *zone=g_time_zone_new_local();
    if (!zone) return 0;
    const char *name=g_time_zone_get_identifier(zone);
    int ok=name && strlen(name)<capacity;
    if (ok) memcpy(output,name,strlen(name)+1);
    g_time_zone_unref(zone);
    return ok;
}
