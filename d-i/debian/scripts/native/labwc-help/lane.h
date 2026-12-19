#ifndef LABWC_HELP_LANE_H
#define LABWC_HELP_LANE_H
#include <stddef.h>
#include <stdint.h>
typedef struct help_lane HelpLane;
typedef struct help_message HelpMessage;
/* One latest pending and completed message per work class. All payloads
 * copied by value; no ARC reference, UI handle or callback crosses threads. */
HelpLane *help_lane_new(void);
void help_lane_stop(HelpLane *lane);
int help_lane_stopping(HelpLane *lane);
void help_lane_mark_done(HelpLane *lane);
int help_lane_done(HelpLane *lane);
/* Consumer watch may retire only after the producer and its replies drain. */
int help_lane_drained(HelpLane *lane);
void help_lane_free(HelpLane *lane); /* only after join and source removal */
int help_lane_fd(HelpLane *lane);
void help_lane_ack(HelpLane *lane);
/* Cancel only explicitly superseded content work. Never supersede a durable
 * state transaction; its outcome must be observed even after a newer intent. */
void help_lane_supersede(HelpLane *lane, int kind, uint64_t generation);
int help_lane_current(HelpLane *lane, int kind, uint64_t generation);
int help_lane_submit(HelpLane *lane, int kind, uint64_t generation, int status,
                     const char *data, size_t length);
HelpMessage *help_lane_take(HelpLane *lane, int wait);
int help_lane_publish(HelpLane *lane, int kind, uint64_t generation, int status,
                      const char *data, size_t length);
HelpMessage *help_lane_result(HelpLane *lane);
int help_message_kind(HelpMessage *message);
uint64_t help_message_generation(HelpMessage *message);
int help_message_status(HelpMessage *message);
const char *help_message_bytes(HelpMessage *message);
size_t help_message_length(HelpMessage *message);
void help_message_free(HelpMessage *message);
#endif
