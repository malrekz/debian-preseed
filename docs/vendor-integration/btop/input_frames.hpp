// Independent input-framing candidate for the packaged btop input owner.
// No terminal configuration, subprocess, privilege or global input hook.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace labwc::btop_candidate {

class InputFrames {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    static constexpr auto escape_grace = std::chrono::milliseconds(40);
    static constexpr std::size_t capacity = 1024;
    static constexpr std::size_t frame_limit = 64;

    // The owner reads at most room() bytes at once. Each byte can enqueue
    // at most one frame; no overflow, eviction or replay is permitted.
    std::size_t room() const noexcept { return capacity - count_; }
    bool ready() const noexcept { return count_ != 0; }

    bool feed(std::string_view bytes, Time stamp) noexcept {
        if (bytes.size() > room()) return false;
        for (unsigned char byte : bytes) consume(byte, stamp);
        return true;
    }

    std::optional<Time> escape_deadline() const noexcept {
        if (state_ != State::escape) return std::nullopt;
        return escape_at_ + escape_grace;
    }

    // Call only after the input descriptor has been checked for readable
    // bytes. A suffix already waiting in the TTY takes precedence.
    void expire(Time stamp) noexcept {
        if (state_ == State::escape && room() &&
            stamp >= escape_at_ + escape_grace) emit();
    }

    std::optional<std::string> take() {
        if (!ready()) return std::nullopt;
        const auto& item = queue_[head_];
        std::string result(item.bytes.data(), item.size);
        head_ = (head_ + 1) % capacity;
        --count_;
        return result;
    }

    void reset() noexcept {
        head_ = count_ = size_ = utf_left_ = paste_match_ = legacy_left_ = 0;
        state_ = State::ground;
    }

private:
    enum class State {
        ground, escape, csi, ss3, discard_csi, utf8,
        string, string_escape, paste, legacy_mouse
    };
    struct Frame {
        std::array<char, frame_limit> bytes{};
        std::size_t size = 0;
    };

    std::array<Frame, capacity> queue_{};
    std::array<char, frame_limit> pending_{};
    std::size_t head_ = 0, count_ = 0, size_ = 0;
    std::size_t utf_left_ = 0, paste_match_ = 0, legacy_left_ = 0;
    unsigned char utf_min_ = 0x80, utf_max_ = 0xbf;
    State state_ = State::ground;
    Time escape_at_{};

    void ground() noexcept {
        size_ = utf_left_ = 0;
        state_ = State::ground;
    }

    void start_escape(Time stamp) noexcept {
        ground();
        pending_[size_++] = '\x1b';
        state_ = State::escape;
        escape_at_ = stamp;
    }

    void emit() noexcept {
        auto& item = queue_[(head_ + count_) % capacity];
        for (std::size_t i = 0; i < size_; ++i) item.bytes[i] = pending_[i];
        item.size = size_;
        ++count_;
        ground();
    }

    bool append(unsigned char byte) noexcept {
        if (size_ == frame_limit) return false;
        pending_[size_++] = static_cast<char>(byte);
        return true;
    }

    static bool final_byte(unsigned char byte) noexcept {
        return byte >= 0x40 && byte <= 0x7e;
    }

    // SGR mouse coordinates must be complete decimal fields, nonzero and
    // representable by the downstream int parser. No stoi prefix acceptance.
    static bool valid_sgr(std::string_view frame) noexcept {
        if (frame.size() < 7 ||
            (frame.back() != 'M' && frame.back() != 'm')) return false;
        unsigned field = 0, digits = 0;
        std::uint32_t value = 0;
        for (std::size_t i = 3; i + 1 < frame.size(); ++i) {
            const unsigned char byte = frame[i];
            if (byte == ';') {
                if (!digits || field == 2 || (field == 1 && !value) ||
                    (field == 0 && value > 1023)) return false;
                ++field;
                value = digits = 0;
            } else {
                if (byte < '0' || byte > '9' || digits == 10) return false;
                const auto digit = static_cast<unsigned>(byte - '0');
                if (value > (2147483647u - digit) / 10u) return false;
                value = value * 10u + digit;
                ++digits;
            }
        }
        return field == 2 && digits != 0 && value != 0;
    }

    void consume(unsigned char byte, Time stamp) noexcept {
        // Discard unsupported bracketed paste as one unit. Pasted commands
        // must never become monitor shortcuts. Only an exact end marker
        // resumes parsing; a reset also clears this state.
        if (state_ == State::paste) {
            constexpr std::string_view end = "\x1b[201~";
            if (byte == static_cast<unsigned char>(end[paste_match_])) {
                if (++paste_match_ == end.size()) {
                    paste_match_ = 0;
                    ground();
                }
            } else {
                paste_match_ = byte == 0x1b ? 1 : 0;
            }
            return;
        }
        if (state_ == State::string || state_ == State::string_escape) {
            if (byte == 0x07 ||
                (state_ == State::string_escape && byte == '\\')) ground();
            else state_ = byte == 0x1b ? State::string_escape : State::string;
            return;
        }
        if (state_ == State::legacy_mouse) {
            if (byte == 0x1b) start_escape(stamp);
            else if (--legacy_left_ == 0) ground();
            return;
        }

        // A new ESC restarts an incomplete control sequence; incomplete
        // CSI tails are never emitted as ordinary keyboard shortcuts.
        if (byte == 0x1b) {
            start_escape(stamp);
            return;
        }
        if (state_ == State::utf8) {
            if (byte >= utf_min_ && byte <= utf_max_) {
                append(byte);
                utf_min_ = 0x80;
                utf_max_ = 0xbf;
                if (--utf_left_ == 0) emit();
                return;
            }
            ground();
            // The invalid continuation is reconsidered as a new byte.
        }

        switch (state_) {
        case State::ground:
            if (byte == 0x9b || byte == 0x8f) {
                start_escape(stamp);
                const bool csi = byte == 0x9b;
                append(csi ? '[' : 'O');
                state_ = csi ? State::csi : State::ss3;
            } else if (byte && byte <= 0x7f) {
                append(byte);
                emit();
            } else if (byte >= 0xc2 && byte <= 0xf4) {
                append(byte);
                state_ = State::utf8;
                utf_left_ = byte <= 0xdf ? 1 : byte <= 0xef ? 2 : 3;
                utf_min_ = byte == 0xe0 ? 0xa0 : byte == 0xf0 ? 0x90 : 0x80;
                utf_max_ = byte == 0xed ? 0x9f : byte == 0xf4 ? 0x8f : 0xbf;
            }
            return;
        case State::escape:
            if (byte == '[' || byte == 'O') {
                append(byte);
                state_ = byte == '[' ? State::csi : State::ss3;
            } else if (byte == ']' || byte == 'P' || byte == 'X' ||
                       byte == '^' || byte == '_') {
                size_ = 0;
                state_ = State::string;
            } else {
                // Unknown ESC/Alt sequences must not become bare Escape
                // or an unrelated shortcut. Preserve only supported keys.
                ground();
            }
            return;
        case State::csi:
        case State::ss3: {
            const bool final = final_byte(byte);
            if ((!final && (byte < 0x20 || byte > 0x3f)) ||
                !append(byte)) {
                state_ = final ? State::ground : State::discard_csi;
                size_ = 0;
                return;
            }
            if (!final) return;
            const std::string_view frame(pending_.data(), size_);
            if (frame == "\x1b[200~") {
                size_ = paste_match_ = 0;
                state_ = State::paste;
            } else if (frame == "\x1b[M") {
                // Legacy X10 mouse has three trailing bytes. btop expects
                // SGR; discard the legacy event rather than its suffix.
                size_ = 0;
                legacy_left_ = 3;
                state_ = State::legacy_mouse;
            } else if (frame.size() >= 3 && frame[1] == '[' && frame[2] == '<' &&
                       !valid_sgr(frame)) {
                ground();
            } else {
                emit();
            }
            return;
        }
        case State::discard_csi:
            if (final_byte(byte)) ground();
            return;
        default:
            ground();
            return;
        }
    }
};

} // namespace labwc::btop_candidate
