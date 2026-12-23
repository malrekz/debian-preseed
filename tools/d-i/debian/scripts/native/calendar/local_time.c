/* GLib timezone adapter. No global TZ changes, localtime()/mktime(),
 * process spawning, filesystem paths from the UI or credentials. */
#include "local_time.h"
#include <glib.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

void *lc_zone_open(const char *identifier) {
    return identifier ? g_time_zone_new_identifier(identifier) : NULL;
}
/* Worker environment has no TZ override; use the operating system zone. */
void *lc_zone_system(void) { return g_time_zone_new_local(); }
size_t lc_zone_identifier(void *zone,char *output,size_t capacity) {
    if (!zone || !output || !capacity) return 0;
    const char *identifier=g_time_zone_get_identifier(zone);
    if (!identifier) return 0;
    size_t length=strnlen(identifier,capacity);
    if (!length || length>=capacity) return 0;
    memcpy(output,identifier,length+1);
    return length;
}
void lc_zone_close(void *zone) {
    if (zone) g_time_zone_unref(zone);
}

int lc_civil_project(void *handle, int64_t epoch, struct lc_civil *civil, int *offset) {
    GTimeZone *zone = handle;
    if (!zone || !civil || !offset) return 0;
    GDateTime *utc = g_date_time_new_from_unix_utc(epoch);
    if (!utc) return 0;
    GDateTime *local = g_date_time_to_timezone(utc,zone);
    g_date_time_unref(utc);
    if (!local) return 0;
    civil->year = g_date_time_get_year(local);
    civil->month = g_date_time_get_month(local);
    civil->day = g_date_time_get_day_of_month(local);
    civil->hour = g_date_time_get_hour(local);
    civil->minute = g_date_time_get_minute(local);
    civil->second = g_date_time_get_second(local);
    gint64 seconds = g_date_time_get_utc_offset(local) / G_TIME_SPAN_SECOND;
    g_date_time_unref(local);
    if (seconds < INT_MIN || seconds > INT_MAX) return 0;
    *offset = (int)seconds;
    return 1;
}

static int equal(const struct lc_civil *a, const struct lc_civil *b) {
    return a->year == b->year && a->month == b->month && a->day == b->day &&
           a->hour == b->hour && a->minute == b->minute && a->second == b->second;
}

int lc_civil_candidates(void *handle, const struct lc_civil *civil,
                        int64_t *first, int64_t *second) {
    GTimeZone *zone = handle;
    if (!zone || !civil || !first || !second) return -1;
    *first = *second = 0;
    /* Interpret the components in UTC only to get the nominal local scalar.
     * Enumerate the bounded universal intervals around that scalar, rather
     * than assuming a fold necessarily changes the DST flag. Round-trip
     * each offset to detect both political and DST clock changes. */
    GDateTime *nominal = g_date_time_new_utc(civil->year,civil->month,civil->day,
                                           civil->hour,civil->minute,civil->second);
    if (!nominal) return -1;
    gint64 scalar = g_date_time_to_unix(nominal);
    g_date_time_unref(nominal);
    int first_interval = g_time_zone_find_interval(zone,G_TIME_TYPE_UNIVERSAL,scalar-172800);
    int last_interval = g_time_zone_find_interval(zone,G_TIME_TYPE_UNIVERSAL,scalar+172800);
    if (first_interval < 0 || last_interval < first_interval ||
        last_interval-first_interval > 32) return -1;
    int count = 0;
    int64_t results[2];
    for (int i = first_interval; i <= last_interval; ++i) {
        gint32 offset = g_time_zone_get_offset(zone,i);
        if (offset < -86400 || offset > 86400) return -1;
        int64_t candidate = scalar - offset;
        struct lc_civil projected;
        int verified_offset;
        if (!lc_civil_project(zone,candidate,&projected,&verified_offset) ||
            !equal(civil,&projected) || verified_offset != offset) continue;
        if ((count>0 && results[0] == candidate) ||
            (count>1 && results[1] == candidate)) continue;
        if (count == 2) return -1;
        results[count++] = candidate;
    }
    if (!count) return 1;
    if (count == 1) { *first = results[0]; return 0; }
    *first = results[0] < results[1] ? results[0] : results[1];
    *second = results[0] < results[1] ? results[1] : results[0];
    return 2;
}
