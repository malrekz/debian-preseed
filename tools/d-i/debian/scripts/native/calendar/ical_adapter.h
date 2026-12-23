#ifndef LABWC_CALENDAR_ICAL_ADAPTER_H
#define LABWC_CALENDAR_ICAL_ADAPTER_H
#include <stddef.h>

enum lc_ical_result {
    LC_ICAL_OK = 0, LC_ICAL_INVALID = 1, LC_ICAL_LIMIT = 2,
    LC_ICAL_SCHEDULED = 3, LC_ICAL_UNSUPPORTED = 4, LC_ICAL_MEMORY = 5
};
enum lc_ical_field {
    LC_UID, LC_SUMMARY, LC_DESCRIPTION, LC_LOCATION, LC_STATUS,
    LC_START, LC_END, LC_DUE, LC_DURATION
};
/* A handle owns all libical objects. Borrowed field strings are valid only
 * until the next library operation or handle destruction. */
int lc_ical_open(const char *raw, size_t length, int kind, void **out);
void lc_ical_close(void *handle);
const char *lc_ical_text(void *handle, int field);
const char *lc_ical_tzid(void *handle, int field);
int lc_ical_flags(void *handle);
/* -1: unsupported schedule; 0..4: once/daily/weekly/monthly/yearly. */
int lc_ical_simple_recurrence(void *handle);
int lc_ical_replace_schedule(void *handle, void *replacement);
int lc_ical_sequence(void *handle);
/* -1 denotes no PERCENT-COMPLETE; admitted values are 0..100. */
int lc_ical_percent_complete(void *handle);
int lc_ical_patch(void *handle, unsigned dirty, const char *summary,
                  const char *description, const char *location,
                  const char *utc_stamp, int complete);
int lc_ical_serialize(void *handle, char **out, size_t *length);
void lc_ical_free_bytes(char *bytes);
#endif
