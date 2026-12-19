// Linux-only candidate shared by the btop input owner and a future
// confined signal broker. No privileged service is installed by this file.
#pragma once

#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <optional>
#include <poll.h>
#include <string_view>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace labwc::btop_candidate {

constexpr bool privileged_signal_allowed(int signal) noexcept {
    switch (signal) {
    case SIGHUP: case SIGINT: case SIGTERM: case SIGKILL:
    case SIGSTOP: case SIGCONT:
        return true;
    default:
        return false;
    }
}

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) noexcept : fd_(fd) {}
    ~UniqueFd() { if (fd_ >= 0) ::close(fd_); }
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    int get() const noexcept { return fd_; }
    explicit operator bool() const noexcept { return fd_ >= 0; }
private:
    int fd_;
};

// The broker interprets this field in its own PID namespace, not one
// selected by the client. A reaped pidfd has Pid: -1 and is rejected.
inline std::optional<pid_t> parse_pidfd_info(std::string_view text) noexcept {
    std::optional<pid_t> pid;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        if (line.substr(0, 4) == "Pid:") {
            if (pid) return std::nullopt;
            line.remove_prefix(4);
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
                line.remove_prefix(1);
            pid_t value = 0;
            const auto result = std::from_chars(line.data(), line.data() + line.size(), value);
            if (result.ec != std::errc{} || result.ptr != line.data() + line.size() ||
                value <= 1) return std::nullopt;
            pid = value;
        }
        if (end == std::string_view::npos) break;
        text.remove_prefix(end + 1);
    }
    return pid;
}

inline std::optional<pid_t> pidfd_identity(int fd) noexcept {
    if (fd < 0) return std::nullopt;
    char path[64];
    const int size = std::snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    if (size <= 0 || static_cast<std::size_t>(size) >= sizeof(path)) return std::nullopt;
    UniqueFd info(::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!info) return std::nullopt;
    char bytes[4096];
    std::size_t used = 0;
    while (used < sizeof(bytes)) {
        const ssize_t got = ::read(info.get(), bytes + used, sizeof(bytes) - used);
        if (got < 0) return std::nullopt;
        if (!got) break;
        used += static_cast<std::size_t>(got);
    }
    if (used == sizeof(bytes)) return std::nullopt;
    return parse_pidfd_info(std::string_view(bytes, used));
}

inline bool pidfd_alive(int fd) noexcept {
    pollfd item{fd, POLLIN, 0};
    // A pidfd becomes readable on exit. Any error or interrupted observation
    // fails closed; neither action nor authorization is automatically retried.
    return fd >= 0 && ::poll(&item, 1, 0) == 0;
}

enum class SignalOutcome { delivered, permission_required, gone, failed };

inline SignalOutcome send_pinned_signal(int fd, int signal) noexcept {
    if (!pidfd_alive(fd)) return SignalOutcome::gone;
    if (::syscall(SYS_pidfd_send_signal, fd, signal, nullptr, 0u) == 0)
        return SignalOutcome::delivered;
    const int error = errno;
    if (error == EPERM) return SignalOutcome::permission_required;
    if (error == ESRCH) return SignalOutcome::gone;
    return SignalOutcome::failed;
}

// The selection owner calls this when opening the process confirmation UI,
// not after the user authorizes the operation. The UI must refresh and
// compare its sampled process identity before presenting the confirmation.
// No raw-PID signal or fallback after PID recycling exists in this path.
inline UniqueFd pin_selected_process(pid_t pid) noexcept {
    if (pid <= 1) return UniqueFd{};
    UniqueFd pinned(static_cast<int>(::syscall(SYS_pidfd_open, pid, 0u)));
    if (!pinned || pidfd_identity(pinned.get()) != pid || !pidfd_alive(pinned.get()))
        return UniqueFd{};
    return pinned;
}

// A root broker receives the already pinned descriptor over D-Bus. Verify
// its type and host-visible identity before even starting authorization.
// Signal 0 is an existence/permission probe and does not deliver a signal.
inline std::optional<pid_t> admit_received_target(int fd, int signal) noexcept {
    if (!privileged_signal_allowed(signal)) return std::nullopt;
    const auto pid = pidfd_identity(fd);
    if (!pid || send_pinned_signal(fd, 0) != SignalOutcome::delivered)
        return std::nullopt;
    return pid;
}

} // namespace labwc::btop_candidate
