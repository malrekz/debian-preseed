/* Bounded libical C ABI for the dedicated calendar worker. No network,
 * credentials, time-zone guessing, clock reads, GTK or file authority. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ical_adapter.h"
#include <libical/ical.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define MAX_RESOURCE (256u * 1024u)
#define MAX_LINE 32768u
#define MAX_COMPONENTS 128u
#define MAX_DEPTH 16u
#define MAX_LINES 8192u
#define MAX_INSTANCES 64u
#define MAX_UID 4096u

struct lex {
    char names[MAX_DEPTH][64];
    unsigned depth, components, lines, roots;
};

static int name_ok(const char *s, size_t n) {
    if (!n || n >= 64) return 0;
    for (size_t i = 0; i < n; ++i) {
        char ch = s[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '-')) return 0;
    }
    return 1;
}

/* Only a lexical budget/structure guard: libical parses properties, parameters
 * and values. Unfold before counting BEGIN/END, including folded adversarial
 * component declarations. Reject ambiguous structural syntax before libical. */
static int logical_line(struct lex *state, const char *line, size_t n) {
    if (++state->lines > MAX_LINES) return LC_ICAL_LIMIT;
    size_t name = 0;
    while (name < n && line[name] != ':' && line[name] != ';') ++name;
    if (name == n || !name_ok(line, name)) return LC_ICAL_INVALID;
    int begin = name == 5 && !strncasecmp(line, "BEGIN", 5);
    int end = name == 3 && !strncasecmp(line, "END", 3);
    if (!begin && !end) return state->depth ? LC_ICAL_OK : LC_ICAL_INVALID;
    if (line[name] != ':') return LC_ICAL_INVALID;
    const char *value = line + name + 1;
    size_t count = n - name - 1;
    if (!name_ok(value, count)) return LC_ICAL_INVALID;
    if (begin) {
        if (state->depth == MAX_DEPTH || ++state->components > MAX_COMPONENTS)
            return LC_ICAL_LIMIT;
        if (!state->depth) {
            if (++state->roots != 1 || count != 9 || strncasecmp(value, "VCALENDAR", 9))
                return LC_ICAL_INVALID;
        }
        memcpy(state->names[state->depth], value, count);
        state->names[state->depth][count] = 0;
        ++state->depth;
    } else {
        if (!state->depth || strlen(state->names[state->depth - 1]) != count ||
            strncasecmp(state->names[state->depth - 1], value, count))
            return LC_ICAL_INVALID;
        --state->depth;
    }
    return LC_ICAL_OK;
}

static int preflight(const char *raw, size_t n) {
    if (!raw || !n) return LC_ICAL_INVALID;
    if (n > MAX_RESOURCE) return LC_ICAL_LIMIT;
    struct lex state = {0};
    char unfolded[MAX_LINE + 1];
    size_t used = 0;
    for (size_t offset = 0; offset < n;) {
        size_t end = offset;
        while (end < n && raw[end] != '\n') ++end;
        size_t finish = end;
        if (finish > offset && raw[finish - 1] == '\r' && end < n) --finish;
        size_t count = finish - offset;
        if (!count) return LC_ICAL_INVALID;
        for (size_t i = offset; i < finish; ++i) {
            unsigned char ch = (unsigned char)raw[i];
            if ((ch < 32 && ch != '\t') || ch == 127) return LC_ICAL_INVALID;
        }
        int continuation = raw[offset] == ' ' || raw[offset] == '\t';
        if (continuation) {
            if (!used) return LC_ICAL_INVALID;
            ++offset;
            --count;
        } else if (used) {
            int rc = logical_line(&state, unfolded, used);
            if (rc) return rc;
            used = 0;
        }
        if (count > MAX_LINE - used) return LC_ICAL_LIMIT;
        memcpy(unfolded + used, raw + offset, count);
        used += count;
        offset = end < n ? end + 1 : end;
    }
    if (used) {
        int rc = logical_line(&state, unfolded, used);
        if (rc) return rc;
    }
    return state.roots == 1 && !state.depth ? LC_ICAL_OK : LC_ICAL_INVALID;
}

struct document {
    icalcomponent *root, *master;
    int kind, scheduled, recurring, read_only;
};

static icalproperty *property(icalcomponent *comp, icalproperty_kind kind) {
    return icalcomponent_get_first_property(comp, kind);
}

static int bounded_text(const char *s, size_t max, int empty) {
    if (!s) return 0;
    size_t len = strnlen(s, max + 1);
    return len <= max && (empty || len);
}

static int bounded_copy(const char *src, size_t max, int empty, char *dst) {
    if (!src || !dst) return 0;
    size_t len = strnlen(src, max + 1);
    if (len > max || (!empty && !len)) return 0;
    memcpy(dst, src, len + 1);
    return 1;
}

static int errors_in_tree(icalcomponent *comp, unsigned depth) {
    if (depth > MAX_DEPTH || icalcomponent_count_errors(comp) != 0) return 1;
    for (icalcomponent *child = icalcomponent_get_first_component(comp, ICAL_ANY_COMPONENT);
         child; child = icalcomponent_get_next_component(comp, ICAL_ANY_COMPONENT))
        if (errors_in_tree(child, depth + 1)) return 1;
    return 0;
}

static int check_singletons(icalcomponent *comp) {
    const icalproperty_kind singleton[] = {
        ICAL_UID_PROPERTY, ICAL_RECURRENCEID_PROPERTY, ICAL_SUMMARY_PROPERTY,
        ICAL_DESCRIPTION_PROPERTY, ICAL_LOCATION_PROPERTY, ICAL_DTSTART_PROPERTY,
        ICAL_DTEND_PROPERTY, ICAL_DUE_PROPERTY, ICAL_DURATION_PROPERTY,
        ICAL_STATUS_PROPERTY, ICAL_PERCENTCOMPLETE_PROPERTY, ICAL_SEQUENCE_PROPERTY,
        ICAL_ORGANIZER_PROPERTY, ICAL_COMPLETED_PROPERTY, ICAL_CREATED_PROPERTY,
        ICAL_DTSTAMP_PROPERTY, ICAL_LASTMODIFIED_PROPERTY, ICAL_RRULE_PROPERTY
    };
    for (size_t i = 0; i < sizeof singleton / sizeof *singleton; ++i)
        if (icalcomponent_count_properties(comp, singleton[i]) > 1) return LC_ICAL_INVALID;
    icalproperty *sequence = property(comp, ICAL_SEQUENCE_PROPERTY);
    if (sequence && icalproperty_get_sequence(sequence) < 0) return LC_ICAL_INVALID;
    icalproperty *percent = property(comp, ICAL_PERCENTCOMPLETE_PROPERTY);
    if (percent) {
        int value = icalproperty_get_percentcomplete(percent);
        if (value < 0 || value > 100) return LC_ICAL_INVALID;
    }
    return LC_ICAL_OK;
}

static int recurrence_key(icalproperty *recurrence, char value[129], char zone[129]) {
    const char *raw = icalproperty_get_value_as_string(recurrence);
    if (!bounded_copy(raw, 128, 0, value)) return LC_ICAL_INVALID;
    icalparameter *tz = icalproperty_get_first_parameter(recurrence, ICAL_TZID_PARAMETER);
    zone[0] = 0;
    if (tz) {
        const char *id = icalparameter_get_tzid(tz);
        if (!bounded_copy(id, 128, 0, zone)) return LC_ICAL_INVALID;
        if (icalproperty_get_next_parameter(recurrence, ICAL_TZID_PARAMETER))
            return LC_ICAL_INVALID;
    }
    return LC_ICAL_OK;
}

static int validate_resource(struct document *doc) {
    if (icalcomponent_isa(doc->root) != ICAL_VCALENDAR_COMPONENT ||
        errors_in_tree(doc->root, 1)) return LC_ICAL_INVALID;
    icalcomponent_kind expected = doc->kind == 0 ? ICAL_VEVENT_COMPONENT : ICAL_VTODO_COMPONENT;
    char uid[MAX_UID + 1] = {0};
    struct { char value[129], zone[129]; } seen[MAX_INSTANCES];
    unsigned instances = 0, masters = 0, exceptions = 0;
    doc->scheduled = property(doc->root, ICAL_METHOD_PROPERTY) != NULL;
    doc->master = NULL;
    doc->recurring = 0;
    doc->read_only = 0;
    for (icalcomponent *part = icalcomponent_get_first_component(doc->root, ICAL_ANY_COMPONENT);
         part; part = icalcomponent_get_next_component(doc->root, ICAL_ANY_COMPONENT)) {
        icalcomponent_kind type = icalcomponent_isa(part);
        if (type == ICAL_VTIMEZONE_COMPONENT) continue;
        if (type != expected || ++instances > MAX_INSTANCES || check_singletons(part))
            return LC_ICAL_INVALID;
        icalproperty *id = property(part, ICAL_UID_PROPERTY);
        const char *current = id ? icalproperty_get_uid(id) : NULL;
        if (!uid[0]) {
            if (!bounded_copy(current, MAX_UID, 0, uid)) return LC_ICAL_INVALID;
        } else {
            if (!bounded_text(current, MAX_UID, 0) || strcmp(uid, current)) return LC_ICAL_INVALID;
        }
        icalproperty *rid = property(part, ICAL_RECURRENCEID_PROPERTY);
        if (!rid) {
            if (++masters != 1) return LC_ICAL_UNSUPPORTED;
            doc->master = part;
        } else {
            if (recurrence_key(rid, seen[exceptions].value, seen[exceptions].zone))
                return LC_ICAL_INVALID;
            for (unsigned i = 0; i < exceptions; ++i)
                if (!strcmp(seen[i].value, seen[exceptions].value) &&
                    !strcmp(seen[i].zone, seen[exceptions].zone)) return LC_ICAL_INVALID;
            ++exceptions;
        }
        if (property(part, ICAL_ORGANIZER_PROPERTY) || property(part, ICAL_ATTENDEE_PROPERTY))
            doc->scheduled = 1;
        if (rid || property(part, ICAL_RRULE_PROPERTY) || property(part, ICAL_RDATE_PROPERTY) ||
            property(part, ICAL_EXDATE_PROPERTY) || property(part, ICAL_EXRULE_PROPERTY))
            doc->recurring = 1;
        for (icalcomponent *child = icalcomponent_get_first_component(part, ICAL_ANY_COMPONENT);
             child; child = icalcomponent_get_next_component(part, ICAL_ANY_COMPONENT))
            if (icalcomponent_isa(child) != ICAL_VALARM_COMPONENT) doc->read_only = 1;
    }
    return masters == 1 ? LC_ICAL_OK : LC_ICAL_UNSUPPORTED;
}

int lc_ical_open(const char *raw, size_t length, int kind, void **out) {
    if (!out || (kind != 0 && kind != 1)) return LC_ICAL_INVALID;
    *out = NULL;
    int rc = preflight(raw, length);
    if (rc) return rc;
    if (length >= SIZE_MAX) return LC_ICAL_INVALID;
    char *terminated = malloc(length + 1);
    if (!terminated) return LC_ICAL_MEMORY;
    memcpy(terminated, raw, length);
    terminated[length] = 0;
    icalcomponent *root = icalparser_parse_string(terminated);
    free(terminated);
    if (!root) return LC_ICAL_INVALID;
    struct document *doc = calloc(1, sizeof *doc);
    if (!doc) { icalcomponent_free(root); return LC_ICAL_MEMORY; }
    doc->root = root;
    doc->kind = kind;
    rc = validate_resource(doc);
    if (rc) { lc_ical_close(doc); return rc; }
    *out = doc;
    return LC_ICAL_OK;
}

void lc_ical_close(void *handle) {
    struct document *doc = handle;
    if (doc) { icalcomponent_free(doc->root); free(doc); }
}

static icalproperty *field_property(struct document *doc, int field) {
    const icalproperty_kind kinds[] = {
        ICAL_UID_PROPERTY, ICAL_SUMMARY_PROPERTY, ICAL_DESCRIPTION_PROPERTY,
        ICAL_LOCATION_PROPERTY, ICAL_STATUS_PROPERTY, ICAL_DTSTART_PROPERTY,
        ICAL_DTEND_PROPERTY, ICAL_DUE_PROPERTY, ICAL_DURATION_PROPERTY
    };
    if (!doc || field < LC_UID || field > LC_DURATION) return NULL;
    return property(doc->master, kinds[field]);
}

const char *lc_ical_text(void *handle, int field) {
    icalproperty *prop = field_property(handle, field);
    if (!prop) return NULL;
    switch (field) {
    case LC_UID: return icalproperty_get_uid(prop);
    case LC_SUMMARY: return icalproperty_get_summary(prop);
    case LC_DESCRIPTION: return icalproperty_get_description(prop);
    case LC_LOCATION: return icalproperty_get_location(prop);
    default: return icalproperty_get_value_as_string(prop);
    }
}

const char *lc_ical_tzid(void *handle, int field) {
    if (field != LC_START && field != LC_END && field != LC_DUE) return NULL;
    icalproperty *prop = field_property(handle, field);
    if (!prop) return NULL;
    icalparameter *tz = icalproperty_get_first_parameter(prop, ICAL_TZID_PARAMETER);
    return tz ? icalparameter_get_tzid(tz) : NULL;
}

int lc_ical_flags(void *handle) {
    struct document *doc = handle;
    return doc ? doc->recurring | (doc->scheduled << 1) | (doc->read_only << 2) : -1;
}

/* Schedule replacement is deliberately limited to a single master and the
 * exact DATE/UTC and simple frequency vocabulary exposed by the UI. Never
 * flatten detached instances, exception dates, duration or TZID semantics. */
int lc_ical_simple_recurrence(void *handle) {
    struct document *doc = handle;
    if (!doc || doc->scheduled || doc->read_only || !doc->master) return -1;
    icalcomponent_kind kind = doc->kind == 0 ? ICAL_VEVENT_COMPONENT : ICAL_VTODO_COMPONENT;
    if (icalcomponent_count_components(doc->root, kind) != 1) return -1;
    icalcomponent *master = doc->master;
    if (property(master, ICAL_DURATION_PROPERTY) || property(master, ICAL_RECURRENCEID_PROPERTY) ||
        property(master, ICAL_RDATE_PROPERTY) || property(master, ICAL_EXDATE_PROPERTY) ||
        property(master, ICAL_EXRULE_PROPERTY)) return -1;
    const icalproperty_kind dates[] = {ICAL_DTSTART_PROPERTY, ICAL_DTEND_PROPERTY, ICAL_DUE_PROPERTY};
    for (size_t i = 0; i < sizeof dates / sizeof *dates; ++i) {
        icalproperty *p = property(master, dates[i]);
        if (!p) continue;
        for (icalparameter *param = icalproperty_get_first_parameter(p, ICAL_ANY_PARAMETER);
             param; param = icalproperty_get_next_parameter(p, ICAL_ANY_PARAMETER))
            if (icalparameter_isa(param) != ICAL_VALUE_PARAMETER) return -1;
        const char *value = icalproperty_get_value_as_string(p);
        if (!value) return -1;
        size_t n = strlen(value);
        if (n != 8 && (n != 16 || value[8] != 'T' || value[15] != 'Z')) return -1;
    }
    icalproperty *rule = property(master, ICAL_RRULE_PROPERTY);
    if (!rule) return 0;
    if (icalproperty_count_parameters(rule) != 0) return -1;
    const char *value = icalproperty_get_value_as_string(rule);
    const char *rules[] = {"FREQ=DAILY", "FREQ=WEEKLY", "FREQ=MONTHLY", "FREQ=YEARLY"};
    if (!value) return -1;
    for (size_t i = 0; i < sizeof rules / sizeof *rules; ++i)
        if (!strcmp(value, rules[i])) return (int)i + 1;
    return -1;
}

int lc_ical_sequence(void *handle) {
    struct document *doc = handle;
    if (!doc) return -1;
    icalproperty *seq = property(doc->master, ICAL_SEQUENCE_PROPERTY);
    return seq ? icalproperty_get_sequence(seq) : 0;
}

int lc_ical_percent_complete(void *handle) {
    struct document *doc = handle;
    if (!doc) return -1;
    icalproperty *percent = property(doc->master, ICAL_PERCENTCOMPLETE_PROPERTY);
    return percent ? icalproperty_get_percentcomplete(percent) : -1;
}

static void remove_property(icalcomponent *master, icalproperty_kind kind) {
    icalproperty *old = property(master, kind);
    if (old) { icalcomponent_remove_property(master, old); icalproperty_free(old); }
}

static int replace_property(icalcomponent *master, icalproperty_kind kind, icalproperty *candidate) {
    if (!candidate) return LC_ICAL_MEMORY;
    remove_property(master, kind);
    icalcomponent_add_property(master, candidate);
    return LC_ICAL_OK;
}

int lc_ical_replace_schedule(void *handle, void *replacement) {
    struct document *doc = handle, *candidate = replacement;
    if (!doc || !candidate || doc->kind != candidate->kind ||
        lc_ical_simple_recurrence(doc) < 0 || lc_ical_simple_recurrence(candidate) < 0)
        return LC_ICAL_UNSUPPORTED;
    const icalproperty_kind kinds[] = {
        ICAL_DTSTART_PROPERTY, ICAL_DTEND_PROPERTY, ICAL_DUE_PROPERTY, ICAL_RRULE_PROPERTY
    };
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; ++i) {
        icalproperty *p = property(candidate->master, kinds[i]);
        if (p) {
            int rc = replace_property(doc->master, kinds[i], icalproperty_new_clone(p));
            if (rc) return rc;
        } else remove_property(doc->master, kinds[i]);
    }
    return validate_resource(doc);
}

static int patch_text(icalcomponent *master, int field, const char *value) {
    const icalproperty_kind kinds[] = {ICAL_SUMMARY_PROPERTY, ICAL_DESCRIPTION_PROPERTY, ICAL_LOCATION_PROPERTY};
    const size_t limits[] = {1024, 16384, 4096};
    if (field < 0 || field > 2 || !bounded_text(value, limits[field], field != 0))
        return LC_ICAL_INVALID;
    for (const unsigned char *ch = (const unsigned char *)value; *ch; ++ch)
        if ((*ch < 32 && (field == 0 || (*ch != '\n' && *ch != '\t'))) || *ch == 127)
            return LC_ICAL_INVALID;
    icalproperty_kind kind = kinds[field];
    if (!*value) { remove_property(master, kind); return LC_ICAL_OK; }
    icalproperty *existing = property(master, kind);
    if (existing) {
        /* Preserve parameters on a field edit instead of replacing all fields. */
        if (field == 0) icalproperty_set_summary(existing, value);
        else if (field == 1) icalproperty_set_description(existing, value);
        else icalproperty_set_location(existing, value);
        return LC_ICAL_OK;
    }
    icalproperty *candidate = field == 0 ? icalproperty_new_summary(value) :
        field == 1 ? icalproperty_new_description(value) : icalproperty_new_location(value);
    return replace_property(master, kind, candidate);
}

static int stamp_ok(const char *stamp, struct icaltimetype *time) {
    if (!stamp || strnlen(stamp, 17) != 16 || stamp[8] != 'T' || stamp[15] != 'Z') return 0;
    for (size_t i = 0; i < 16; ++i)
        if (i != 8 && i != 15 && (stamp[i] < '0' || stamp[i] > '9')) return 0;
    *time = icaltime_from_string(stamp);
    return !icaltime_is_null_time(*time) && icaltime_is_valid_time(*time) && icaltime_is_utc(*time);
}

int lc_ical_patch(void *handle, unsigned dirty, const char *summary,
                  const char *description, const char *location,
                  const char *utc_stamp, int complete) {
    struct document *doc = handle;
    if (!doc || (dirty & ~7u) || (complete != 0 && complete != 1) ||
        (complete && dirty) || (!complete && !dirty)) return LC_ICAL_INVALID;
    if (doc->scheduled) return LC_ICAL_SCHEDULED;
    if (doc->read_only || (complete && (doc->kind != 1 || doc->recurring)))
        return LC_ICAL_UNSUPPORTED;
    int seq = lc_ical_sequence(doc);
    struct icaltimetype now;
    if (seq < 0 || seq == INT_MAX || !stamp_ok(utc_stamp, &now)) return LC_ICAL_INVALID;
    const char *values[] = {summary, description, location};
    for (int i = 0; i < 3; ++i) {
        if (dirty & (1u << i)) {
            int rc = patch_text(doc->master, i, values[i]);
            if (rc) return rc;
        }
    }
    if (complete) {
        if (replace_property(doc->master, ICAL_STATUS_PROPERTY, icalproperty_new_status(ICAL_STATUS_COMPLETED)) ||
            replace_property(doc->master, ICAL_PERCENTCOMPLETE_PROPERTY, icalproperty_new_percentcomplete(100)) ||
            replace_property(doc->master, ICAL_COMPLETED_PROPERTY, icalproperty_new_completed(now)))
            return LC_ICAL_MEMORY;
    }
    if (replace_property(doc->master, ICAL_SEQUENCE_PROPERTY, icalproperty_new_sequence(seq + 1)) ||
        replace_property(doc->master, ICAL_DTSTAMP_PROPERTY, icalproperty_new_dtstamp(now)) ||
        replace_property(doc->master, ICAL_LASTMODIFIED_PROPERTY, icalproperty_new_lastmodified(now)))
        return LC_ICAL_MEMORY;
    return validate_resource(doc);
}

int lc_ical_serialize(void *handle, char **out, size_t *length) {
    struct document *doc = handle;
    if (!doc || !out || !length) return LC_ICAL_INVALID;
    *out = NULL; *length = 0;
    char *raw = icalcomponent_as_ical_string_r(doc->root);
    if (!raw) return LC_ICAL_MEMORY;
    size_t len = strnlen(raw, MAX_RESOURCE + 1);
    int rc = preflight(raw, len);
    if (rc) { icalmemory_free_buffer(raw); return rc; }
    *out = raw; *length = len;
    return LC_ICAL_OK;
}

void lc_ical_free_bytes(char *bytes) { icalmemory_free_buffer(bytes); }
