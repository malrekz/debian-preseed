/* Isolated Help mailbox fixture. Only the private lane's allocation is
 * fault-injected. No services, user data or installed helpers are used. */
#include "lane.h"
#include <assert.h>
#include <poll.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int fail_allocation, attempts;
static HelpLane *supersede_during_allocation;
void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size) {
    ++attempts;
    if (supersede_during_allocation) {
        /* Deterministically simulate a newer UI generation arriving
         * during the copy/allocation window without a second thread. */
        HelpLane *lane = supersede_during_allocation;
        supersede_during_allocation = NULL;
        help_lane_supersede(lane, 2, 4);
    }
    return fail_allocation ? NULL : __real_malloc(size);
}
static int readable(HelpLane *lane) {
    struct pollfd fd = {help_lane_fd(lane), POLLIN, 0};
    return poll(&fd, 1, 0);
}
int main(void) {
    const char bytes[] = "reply";
    HelpLane *lane = help_lane_new();
    assert(lane);
    help_lane_supersede(lane, 2, 2);
    fail_allocation = 1;
    attempts = 0;
    assert(help_lane_publish(lane, 2, 1, 0, bytes, sizeof bytes - 1));
    assert(!help_lane_submit(lane, 2, 1, 0, bytes, sizeof bytes - 1));
    assert(attempts == 0);
    assert(!help_lane_result(lane) && readable(lane) == 0);
    assert(!help_lane_publish(lane, 2, 2, 0, bytes, sizeof bytes - 1));
    assert(attempts == 1 && !help_lane_result(lane) && readable(lane) == 0);
    supersede_during_allocation = lane;
    assert(help_lane_publish(lane, 2, 3, 0, bytes, sizeof bytes - 1));
    assert(attempts == 2 && !help_lane_result(lane) && readable(lane) == 0);
    fail_allocation = 0;
    assert(help_lane_publish(lane, 2, 4, 0, bytes, sizeof bytes - 1));
    assert(attempts == 3 && readable(lane) == 1);
    help_lane_ack(lane);
    HelpMessage *message = help_lane_result(lane);
    assert(message && help_message_generation(message) == 4);
    assert(help_message_length(message) == sizeof bytes - 1);
    assert(!memcmp(help_message_bytes(message), bytes, sizeof bytes - 1));
    help_message_free(message);
    assert(!help_lane_result(lane) && readable(lane) == 0);
    help_lane_stop(lane);
    assert(!help_lane_publish(lane, 2, 5, 0, bytes, sizeof bytes - 1));
    assert(attempts == 3);
    help_lane_free(lane);
    return 0;
}
