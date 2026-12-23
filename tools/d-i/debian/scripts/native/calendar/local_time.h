#ifndef LABWC_CALENDAR_LOCAL_TIME_H
#define LABWC_CALENDAR_LOCAL_TIME_H
#include <stdint.h>
#include <stddef.h>
struct lc_civil {
    int year, month, day, hour, minute, second;
};
void *lc_zone_open(const char *identifier);
void *lc_zone_system(void);
size_t lc_zone_identifier(void *zone,char *output,size_t capacity);
void lc_zone_close(void *zone);
/* 0 valid, 1 nonexistent, 2 ambiguous, -1 invalid. Two candidates are
 * returned for a fold, sorted by ascending UTC instant. */
int lc_civil_candidates(void *zone, const struct lc_civil *civil,
                        int64_t *first, int64_t *second);
int lc_civil_project(void *zone, int64_t epoch, struct lc_civil *civil, int *offset);
#endif
