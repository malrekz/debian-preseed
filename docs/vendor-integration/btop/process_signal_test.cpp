// Pure admission fixtures. No pidfd is opened and no signal is sent.
#include "process_signal.hpp"
#include <cassert>

using namespace labwc::btop_candidate;

int main() {
    assert(parse_pidfd_info("pos:\t0\nflags:\t02000002\nPid:\t42\nNSpid:\t42\n") == 42);
    assert(!parse_pidfd_info("Pid:\t1\n"));
    assert(!parse_pidfd_info("Pid:\t0\n"));
    assert(!parse_pidfd_info("Pid:\t-1\n"));
    assert(!parse_pidfd_info("Pid:\t-42\n"));
    assert(!parse_pidfd_info("Pid:\t42evil\n"));
    assert(!parse_pidfd_info("Pid:\t42\nPid:\t43\n"));
    assert(!parse_pidfd_info("Pid:\t2147483648\n"));
    assert(!parse_pidfd_info("NSpid:\t42\n"));
    assert(!parse_pidfd_info(""));
    assert(privileged_signal_allowed(SIGTERM));
    assert(privileged_signal_allowed(SIGKILL));
    assert(privileged_signal_allowed(SIGINT));
    assert(privileged_signal_allowed(SIGHUP));
    assert(privileged_signal_allowed(SIGSTOP));
    assert(privileged_signal_allowed(SIGCONT));
    assert(!privileged_signal_allowed(0));
    assert(!privileged_signal_allowed(-1));
    assert(!privileged_signal_allowed(SIGUSR1));
    assert(!privileged_signal_allowed(65535));
}
