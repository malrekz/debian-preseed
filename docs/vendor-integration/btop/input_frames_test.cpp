// Data-only regression fixture. Build/run only in an approved isolated
// development guest. No real TTY, devices, configuration or host services.
#include "input_frames.hpp"
#include <cassert>
#include <string>
#include <string_view>

using labwc::btop_candidate::InputFrames;
using namespace std::chrono_literals;

int main() {
    InputFrames input;
    const auto now = InputFrames::Time{};
    constexpr std::string_view up = "\x1b[<64;12;25M";
    constexpr std::string_view down = "\x1b[<65;12;25M";
    constexpr std::string_view release = "\x1b[<0;12;25m";

    for (std::string_view event : {up, down, release}) {
        // Every possible read boundary, including the bare ESC prefix.
        for (std::size_t split = 1; split < event.size(); ++split) {
            input.reset();
            assert(input.feed(event.substr(0, split), now));
            input.expire(now + 20ms);
            assert(!input.ready());
            assert(input.feed(event.substr(split), now + 20ms));
            assert(input.take() == event);
            assert(!input.ready());
        }
    }

    input.reset();
    assert(input.feed(std::string(up) + std::string(down) +
                      std::string(release) + "m\x1b[A", now));
    assert(input.take() == up);
    assert(input.take() == down);
    assert(input.take() == release);
    assert(input.take() == "m");
    assert(input.take() == "\x1b[A");
    assert(!input.ready());

    assert(input.feed("\x1b", now));
    assert(input.escape_deadline() == now + InputFrames::escape_grace);
    input.expire(now + 39ms);
    assert(!input.ready());
    input.expire(now + 40ms);
    assert(input.take() == "\x1b");

    // Once CSI is recognized, even a delayed terminator is not Escape or m.
    assert(input.feed("\x1b[<65;12;", now));
    input.expire(now + 5s);
    assert(!input.ready());
    assert(input.feed("25m", now + 5s));
    assert(input.take() == "\x1b[<65;12;25m");

    for (std::string_view malformed : {
            "\x1b[<65;0;1m", "\x1b[<65;1;0m", "\x1b[<65;;1m",
            "\x1b[<65;2147483648;1m", "\x1b[<65;1;1;2m",
            "\x1b[<1024;1;1m", "\x1b[<65;1;1~"}) {
        assert(input.feed(malformed, now));
        assert(!input.ready());
    }

    assert(input.feed("\x1b[<" + std::string(200, '9') + ";1;1m", now));
    assert(!input.ready());
    assert(input.feed("q", now));
    assert(input.take() == "q");

    assert(input.feed("\x1b]title with m", now));
    assert(!input.ready());
    assert(input.feed("\x1b\\\x1b[200~m\x1b[20", now));
    assert(!input.ready());
    assert(input.feed("1~\x1b[Mabc\x1bOP", now));
    assert(input.take() == "\x1bOP");
    assert(!input.ready());

    assert(input.feed("\xc3", now));
    assert(!input.ready());
    assert(input.feed("\xa5\xf0\x9f", now));
    assert(input.take() == "\xc3\xa5");
    assert(!input.ready());
    assert(input.feed("\x98\x80", now));
    assert(input.take() == "\xf0\x9f\x98\x80");
    assert(input.feed("\xed\xa0\x80", now));
    assert(!input.ready());

    assert(input.feed(std::string(InputFrames::capacity, 'x'), now));
    assert(input.room() == 0);
    assert(!input.feed("q", now));
    for (std::size_t i = 0; i < InputFrames::capacity; ++i)
        assert(input.take() == "x");
    assert(!input.ready());
    assert(input.feed("\x1b[<64;1", now));
    input.reset();
    assert(!input.ready());
    assert(input.feed("m", now));
    assert(input.take() == "m");
}
