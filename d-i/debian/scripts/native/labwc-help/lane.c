/* Bounded event-driven, thread-local model transport. GLib mutex/condition
 * variables protect C-owned buffers; eventfd is the only UI wakeup. */
#include "lane.h"
#include <errno.h>
#include <glib.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define KINDS 8
#define MAX_PAYLOAD (2u * 1024u * 1024u)
struct help_message {
    int kind, status;
    uint64_t generation;
    size_t length;
    char data[];
};
struct help_lane {
    GMutex mutex;
    GCond cond;
    int fd;
    bool stopping, done;
    unsigned next_pending, next_completed;
    uint64_t latest[KINDS]; /* retained after dequeue, independently per kind */
    HelpMessage *pending[KINDS], *completed[KINDS];
};
static HelpMessage *make_message(int kind, uint64_t gen, int status,
                                  const char *data, size_t length) {
    if (length > MAX_PAYLOAD || length > SIZE_MAX - sizeof(HelpMessage) - 1U) return NULL;
    HelpMessage *m = malloc(sizeof *m + length + 1);
    if (!m) return NULL;
    m->kind = kind; m->generation = gen; m->status = status; m->length = length;
    if (length) memcpy(m->data, data, length);
    m->data[length] = 0;
    return m;
}
static void notify(HelpLane *lane) {
    const uint64_t value = 1;
    ssize_t rc;
    do { rc = write(lane->fd, &value, sizeof value); } while (rc < 0 && errno == EINTR);
    /* EAGAIN means the descriptor is already readable. It is never closed
     * while either owner can call notify(). */
}
HelpLane *help_lane_new(void) {
    HelpLane *lane = calloc(1, sizeof *lane);
    if (!lane) return NULL;
    lane->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (lane->fd < 0) { free(lane); return NULL; }
    g_mutex_init(&lane->mutex);
    g_cond_init(&lane->cond);
    return lane;
}
void help_lane_stop(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    lane->stopping = true;
    for (int i = 0; i < KINDS; ++i) {
        free(lane->pending[i]); lane->pending[i] = NULL;
    }
    g_cond_broadcast(&lane->cond);
    g_mutex_unlock(&lane->mutex);
}
int help_lane_stopping(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    bool value = lane->stopping;
    g_mutex_unlock(&lane->mutex);
    return value;
}
void help_lane_mark_done(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    lane->done = true;
    lane->stopping = true;
    g_mutex_unlock(&lane->mutex);
    notify(lane);
}
int help_lane_done(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    bool value = lane->done;
    g_mutex_unlock(&lane->mutex);
    return value;
}
/* The consumer may observe done immediately after a receive returned NULL.
 * Test terminal state and all completed slots under the same lock so that
 * the final publication can never be stranded behind a removed fd watch. */
int help_lane_drained(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    bool value = lane->done;
    for (unsigned i = 0; value && i < KINDS; ++i)
        if (lane->completed[i]) value = false;
    g_mutex_unlock(&lane->mutex);
    return value;
}
void help_lane_free(HelpLane *lane) {
    if (!lane) return;
    for (int i = 0; i < KINDS; ++i) {
        free(lane->pending[i]); free(lane->completed[i]);
    }
    close(lane->fd);
    g_cond_clear(&lane->cond);
    g_mutex_clear(&lane->mutex);
    free(lane);
}
int help_lane_fd(HelpLane *lane) { return lane->fd; }
void help_lane_ack(HelpLane *lane) {
    uint64_t count;
    ssize_t rc;
    do { rc = read(lane->fd, &count, sizeof count); } while (rc < 0 && errno == EINTR);
}
static void advance_locked(HelpLane *lane, int kind, uint64_t gen) {
    if (gen <= lane->latest[kind]) return;
    lane->latest[kind] = gen;
    HelpMessage **slots[] = {&lane->pending[kind], &lane->completed[kind]};
    for (unsigned i = 0; i < G_N_ELEMENTS(slots); ++i) {
        if (*slots[i] && (*slots[i])->generation < gen) {
            free(*slots[i]);
            *slots[i] = NULL;
        }
    }
}
void help_lane_supersede(HelpLane *lane, int kind, uint64_t gen) {
    if (!lane || kind < 0 || kind >= KINDS) return;
    g_mutex_lock(&lane->mutex);
    if (!lane->stopping) advance_locked(lane, kind, gen);
    g_mutex_unlock(&lane->mutex);
}
int help_lane_current(HelpLane *lane, int kind, uint64_t gen) {
    if (!lane || kind < 0 || kind >= KINDS) return 0;
    g_mutex_lock(&lane->mutex);
    bool current = !lane->stopping && gen >= lane->latest[kind];
    g_mutex_unlock(&lane->mutex);
    return current;
}
/* Admission must be checked under the mutex before and after the
 * potentially large allocation/copy. Do not hold it across that work:
 * the GTK owner must be able to cancel a generation promptly. */
enum put_admission { PUT_STOPPED, PUT_STALE, PUT_CURRENT };
static enum put_admission admit_locked(HelpLane *lane, HelpMessage **slots,
                                       int kind, uint64_t gen) {
    if (lane->stopping) return PUT_STOPPED;
    if (gen < lane->latest[kind] ||
        (slots[kind] && slots[kind]->generation > gen)) return PUT_STALE;
    return PUT_CURRENT;
}
static int put(HelpLane *lane, HelpMessage **slots, int kind, uint64_t gen,
               int status, const char *data, size_t length, bool complete) {
    if (kind < 0 || kind >= KINDS || length > MAX_PAYLOAD || (length && !data))
        return 0;
    g_mutex_lock(&lane->mutex);
    enum put_admission admission = admit_locked(lane, slots, kind, gen);
    g_mutex_unlock(&lane->mutex);
    /* Superseded completion is cancellation, not a worker failure. Avoid
     * allocating/copying an already obsolete payload or waking the UI. */
    if (admission != PUT_CURRENT) return admission == PUT_STALE && complete;

    HelpMessage *m = make_message(kind, gen, status, data, length);
    g_mutex_lock(&lane->mutex);
    admission = admit_locked(lane, slots, kind, gen);
    if (admission != PUT_CURRENT || !m) {
        g_mutex_unlock(&lane->mutex);
        free(m);
        /* Cancellation may have raced an allocation failure. Only an
         * allocation failure for still-current work is a worker failure. */
        return admission == PUT_STALE && complete;
    }
    advance_locked(lane, kind, gen);
    free(slots[kind]); slots[kind] = m;
    if (!complete) g_cond_signal(&lane->cond);
    g_mutex_unlock(&lane->mutex);
    if (complete) notify(lane);
    return 1;
}
int help_lane_submit(HelpLane *lane, int kind, uint64_t gen, int status,
                     const char *data, size_t length) {
    return lane ? put(lane, lane->pending, kind, gen, status, data, length, false) : 0;
}
int help_lane_publish(HelpLane *lane, int kind, uint64_t gen, int status,
                      const char *data, size_t length) {
    return lane ? put(lane, lane->completed, kind, gen, status, data, length, true) : 0;
}
/* Round-robin work classes prevent sustained search or navigation from
 * starving find/state replies. Each class still coalesces to its latest
 * generation. Initialization is the only request before the first reply. */
static HelpMessage *take_next(HelpMessage **slots, unsigned *next) {
    for (unsigned offset = 0; offset < KINDS; ++offset) {
        unsigned i = (*next + offset) % KINDS;
        if (slots[i]) {
            HelpMessage *m = slots[i];
            slots[i] = NULL;
            *next = (i + 1) % KINDS;
            return m;
        }
    }
    return NULL;
}
HelpMessage *help_lane_take(HelpLane *lane, int wait) {
    HelpMessage *m = NULL;
    g_mutex_lock(&lane->mutex);
    while (!lane->stopping && !(m = take_next(lane->pending, &lane->next_pending)) && wait)
        g_cond_wait(&lane->cond, &lane->mutex);
    g_mutex_unlock(&lane->mutex);
    return m;
}
HelpMessage *help_lane_result(HelpLane *lane) {
    g_mutex_lock(&lane->mutex);
    HelpMessage *m = take_next(lane->completed, &lane->next_completed);
    g_mutex_unlock(&lane->mutex);
    return m;
}
int help_message_kind(HelpMessage *m) { return m->kind; }
uint64_t help_message_generation(HelpMessage *m) { return m->generation; }
int help_message_status(HelpMessage *m) { return m->status; }
const char *help_message_bytes(HelpMessage *m) { return m->data; }
size_t help_message_length(HelpMessage *m) { return m->length; }
void help_message_free(HelpMessage *m) { free(m); }
