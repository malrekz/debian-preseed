#ifndef LABWC_CALENDAR_PRIVATE_WORKER_H
#define LABWC_CALENDAR_PRIVATE_WORKER_H
#include <stddef.h>
#include <stdint.h>
/* Frame return values: 0 complete, -1 invalid/I/O, -2 timeout,
 * -3 cancelled, -4 disconnected. Any nonzero invalidates the stream. */
int lc_worker_spawn(const char *path, char *const *argv, char *const *env, void **out);
int lc_worker_socket(void *worker);
int lc_worker_pidfd(void *worker);
/* 0 orderly/reaped, 1 forced/reaped, -1 cleanup uncertain. */
int lc_worker_stop(void *worker, int *exit_status);
int lc_worker_adopt(void);
void lc_worker_close_fd(int fd);
int lc_frame_send(int fd, int pidfd, int cancel, const char *data, size_t length,
                  int64_t deadline);
int lc_frame_receive(int fd, int pidfd, int cancel, size_t limit,
                     int64_t deadline, char **data, size_t *length);
/* 1 incomplete (including EAGAIN), 0 complete, negative as above.
 * Never blocks; caller polls the borrowed socket and enforces cancellation. */
int lc_worker_read_step(void *worker, size_t limit, int64_t deadline,
                        char **data, size_t *length);
void lc_frame_free(char *data);
#endif
