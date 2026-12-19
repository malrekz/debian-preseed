// Narrow C ABI around the distribution's TOML parser. No I/O or launch authority.
#include <toml++/toml.hpp>
#include <cmath>
#include <cstddef>
#include <string_view>

extern "C" int tomat_hook_parse(const char *data, size_t size, int long_break,
                                int *seconds, int *enabled) noexcept {
    if (!data || !seconds || !enabled || !size || size > 65536 ||
        (long_break != 0 && long_break != 1)) return -1;
    try {
        const auto doc = toml::parse(std::string_view(data, size));
        *enabled = 1;
        if (const auto *display = doc.get("display")) {
            const auto *table = display->as_table();
            if (!table) return -1;
            if (const auto *v = table->get("overlays")) {
                if (!v->is_boolean()) return -1;
                *enabled = v->as_boolean()->get() ? 1 : 0;
            }
        }
        // Match the existing hook: disabled overlays do not require a timer.
        if (!*enabled) { *seconds = 0; return 0; }
        double minutes = long_break ? 15.0 : 5.0;
        if (const auto *timer = doc.get("timer")) {
            const auto *table = timer->as_table();
            if (!table) return -1;
            if (const auto *v = table->get(long_break ? "long_break" : "break")) {
                if (v->is_integer()) minutes = static_cast<double>(v->as_integer()->get());
                else if (v->is_floating_point()) minutes = v->as_floating_point()->get();
                else return -1;
            }
        }
        if (!std::isfinite(minutes) || minutes <= 0.0 || minutes > 600.0) return -1;
        *seconds = static_cast<int>(std::ceil(minutes * 60.0));
        return 0;
    } catch (...) {
        return -1;
    }
}
