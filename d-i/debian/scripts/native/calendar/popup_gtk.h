#ifndef LABWC_CALENDAR_POPUP_GTK_H
#define LABWC_CALENDAR_POPUP_GTK_H

#include <stddef.h>

enum lc_popup_event {
    LC_POPUP_READY = 1,
    LC_POPUP_CLOSE,
    LC_POPUP_PREVIOUS_MONTH,
    LC_POPUP_NEXT_MONTH,
    LC_POPUP_TODAY,
    LC_POPUP_DAY,
    LC_POPUP_ROW,
    LC_POPUP_REFRESH,
    LC_POPUP_KEY,
    LC_POPUP_SOURCE
};

struct lc_popup_day {
    const char *label, *date;
    int outside_month, today, selected, weekend;
    int event_count, pending_task_count, completed_task_count;
    int incomplete, known;
};

struct lc_popup_row {
    const char *label;
    const char *kind;
    int stale, incomplete;
};

/* Borrowed read-only value for the duration of the callback. */
typedef void (*lc_popup_event_cb)(void *view, int event, const char *value,
                                  void *data);

int lc_popup_run(int argc, char **argv, lc_popup_event_cb callback, void *data);
void lc_popup_present(void *view);
void lc_popup_set_month(void *view, const char *label);
void lc_popup_set_status(void *view, const char *message, int busy);
void lc_popup_set_days(void *view, const struct lc_popup_day *days, size_t count);
void lc_popup_set_agenda(void *view, const struct lc_popup_row *rows, size_t count,
                         const char *heading, int undated_tasks, int overflow);
void lc_popup_close(void *view);
void lc_popup_set_detail(void *view,const char *label);
int lc_popup_local_zone(char *output,size_t capacity);
int lc_popup_id(char *output);

#endif
