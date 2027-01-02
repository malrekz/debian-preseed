## Linux event-driven scheduling wake primitive. Absolute realtime deadlines
## are separate from monotonic operation deadlines. No periodic sleeps,
## wall-clock adjustment, service management, or ownership of caller FDs.
import std/options

{.emit: """
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

static int lc_wake_open(void) {
    return timerfd_create(CLOCK_REALTIME,TFD_CLOEXEC|TFD_NONBLOCK);
}
static int lc_wake_arm(int fd,int enabled,int64_t epoch) {
    struct itimerspec timer = {0};
    if (fd < 0 || epoch < 0) return -1;
    if (enabled) {
        time_t seconds = (time_t)epoch;
        if ((int64_t)seconds != epoch) return -1;
        timer.it_value.tv_sec = seconds;
        /* An all-zero it_value disarms instead of scheduling epoch zero. */
        if (!epoch) timer.it_value.tv_nsec = 1;
    }
    return timerfd_settime(fd,enabled ? TFD_TIMER_ABSTIME|TFD_TIMER_CANCEL_ON_SET : 0,
                           &timer,NULL);
}
static void lc_wake_close(int fd) { if (fd >= 0) close(fd); }
/* 1 due, 2 realtime discontinuity, 4 control, 8 shutdown, 16 sound, 32 readiness,
 * 64 UI worker response, 128 linked worker response, 256 local linked response, -1 error.
 * Cancellation wins. A control+timer event can be processed together. */
static int lc_wake_wait(int timer,int control,int cancel,int child,int watcher,int worker,int linked,int local_linked) {
    if (timer < 0 || (control < 0 && cancel < 0 && child < 0 && watcher < 0 && worker < 0 && linked < 0 && local_linked < 0)) return -1;
    const int descriptors[]={timer,control,cancel,child,watcher,worker,linked,local_linked};
    for (unsigned i=0;i<8;++i)
        for (unsigned j=i+1;j<8;++j)
            if (descriptors[i]>=0 && descriptors[i]==descriptors[j]) return -1;
    for (;;) {
        struct pollfd f[8] = {{timer,POLLIN,0},{control,POLLIN,0},{cancel,POLLIN,0},
                              {child,POLLIN,0},{watcher,POLLIN,0},{worker,POLLIN,0},{linked,POLLIN,0},
                              {local_linked,POLLIN,0}};
        int rc = poll(f,8,-1);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return -1;
        if (f[2].revents) return 8;
        if (f[1].revents & (POLLERR|POLLHUP|POLLNVAL)) return 8;
        if (f[0].revents & (POLLERR|POLLHUP|POLLNVAL)) return -1;
        if ((f[3].revents|f[4].revents) & (POLLERR|POLLNVAL)) return -1;
        int result = (f[1].revents & POLLIN) ? 4 : 0;
        if (f[3].revents & (POLLIN|POLLHUP)) result |= 16;
        if (f[4].revents & (POLLIN|POLLHUP)) result |= 32;
        /* A private response failure belongs to its owner, not the timer. */
        if (f[5].revents) result |= 64;
        if (f[6].revents) result |= 128;
        if (f[7].revents) result |= 256;
        if (f[0].revents & POLLIN) {
            uint64_t count;
            ssize_t n;
            do { n = read(timer,&count,sizeof count); } while (n < 0 && errno == EINTR);
            if (n < 0 && errno == ECANCELED) result |= 2;
            else if (n == sizeof count && count) result |= 1;
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!result) continue;
            } else return -1;
        }
        if (result) return result;
        return -1;
    }
}
""".}
proc openRaw():cint {.importc:"lc_wake_open",nodecl.}
proc armRaw(fd,enabled:cint; epoch:int64):cint {.importc:"lc_wake_arm",nodecl.}
proc closeRaw(fd:cint) {.importc:"lc_wake_close",nodecl.}
proc waitRaw(timer,control,cancel,child,watcher,worker,linked,localLinked:cint):cint {.importc:"lc_wake_wait",nodecl.}

type
  WakeReason* = enum dueWake,clockChangedWake,controlWake,shutdownWake,childWake,readinessWake,workerWake,linkedWake,localLinkedWake
  ScheduleWake* = object
    handle:cint # FD + 1, zero closed

proc close*(wake:var ScheduleWake) =
  if wake.handle>0:closeRaw(wake.handle-1)
  wake.handle = 0
proc `=destroy`*(wake: ScheduleWake) {.raises: [].} =
  if wake.handle > 0: closeRaw(wake.handle - 1)
proc `=copy`*(dest: var ScheduleWake; source: ScheduleWake)
  {.error: "Schedule wake descriptors are move-only".}

proc openScheduleWake*():ScheduleWake =
  let fd = openRaw()
  if fd<0:raise newException(IOError,"calendar timer unavailable")
  result.handle = fd+1

proc arm*(wake:var ScheduleWake; deadline:Option[int64]) =
  ## No scheduled work means disarm, not a periodic idle poll. A caller
  ## must supply a control/shutdown descriptor to every wait.
  if wake.handle<=0 or (deadline.isSome and deadline.get()<0):
    raise newException(ValueError,"invalid calendar timer deadline")
  if armRaw(wake.handle-1,cint(deadline.isSome),deadline.get(0'i64))!=0:
    raise newException(IOError,"calendar timer arm failed")

proc wait*(wake:var ScheduleWake; control,cancel:cint; child:cint = -1; watcher:cint = -1;
           worker:cint = -1; linked:cint = -1; localLinked:cint = -1):set[WakeReason] =
  if wake.handle<=0:raise newException(IOError,"calendar timer unavailable")
  let flags = waitRaw(wake.handle-1,control,cancel,child,watcher,worker,linked,localLinked)
  if flags<0:raise newException(IOError,"calendar scheduler wake failed")
  if (flags and 1)!=0:result.incl(dueWake)
  if (flags and 2)!=0:result.incl(clockChangedWake)
  if (flags and 4)!=0:result.incl(controlWake)
  if (flags and 8)!=0:result.incl(shutdownWake)
  if (flags and 16)!=0:result.incl(childWake)
  if (flags and 32)!=0:result.incl(readinessWake)
  if (flags and 64)!=0:result.incl(workerWake)
  if (flags and 128)!=0:result.incl(linkedWake)
  if (flags and 256)!=0:result.incl(localLinkedWake)
