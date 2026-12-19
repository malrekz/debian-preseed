## Shared monotonic clock and absolute-deadline FD readiness. Linux only.
{.emit: """
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>
static int64_t mv_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
/* A cancellation event always wins over simultaneous I/O readiness.
 * Borrowed descriptors are never read or closed. Keep one absolute
 * deadline and bounded stack storage across interrupted waits. */
int installer_native_wait_fd_cancel(int fd, short events, int64_t deadline,
                                    const int *cancel, size_t count) {
    if(fd<0||count>31||(count&&!cancel))return -1;
    struct pollfd p[32];
    p[0]=(struct pollfd){fd,events,0};
    for(size_t i=0;i<count;++i) {
        if(cancel[i]<3||cancel[i]==fd)return -1;
        p[i+1]=(struct pollfd){cancel[i],POLLIN,0};
    }
    for (;;) {
        int64_t now = mv_now();
        if (now < 0 || deadline <= now) return -1;
        int64_t left = deadline - now;
        int rc = poll(p, count+1, left > INT_MAX ? INT_MAX : (int)left);
        if (rc < 0 && errno == EINTR) continue;
        if(rc<=0)return -1;
        for(size_t i=1;i<=count;++i)if(p[i].revents)return -1;
        if (!(p[0].revents & events) ||
            (p[0].revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
        return 0;
    }
}
int installer_native_wait_fd(int fd, short events, int64_t deadline) {
    return installer_native_wait_fd_cancel(fd,events,deadline,NULL,0);
}

""".}
proc rawNow(): int64 {.importc: "mv_now", nodecl.}
proc monotonicMillis*(): int64 =
  result = rawNow()
  if result < 0: raise newException(IOError, "monotonic clock unavailable")

proc deadlineAfter*(milliseconds: int): int64 =
  if milliseconds <= 0 or milliseconds > 300000:
    raise newException(ValueError, "invalid deadline")
  monotonicMillis() + int64(milliseconds)

proc remainingMillis*(deadline: int64): int64 =
  max(0'i64, deadline - monotonicMillis())
