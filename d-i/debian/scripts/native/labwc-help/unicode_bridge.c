/* GLib/Pango define the ABI and Unicode semantics; no GTK or I/O. */
#include "unicode_bridge.h"
#include <glib.h>
#include <pango/pango.h>
#include <limits.h>
#define MAX_TEXT (512u * 1024u)
char *help_normalize(const char *text, size_t length) {
    if (!text || length > MAX_TEXT || !g_utf8_validate(text, (gssize)length, NULL))
        return NULL;
    char *normalized = g_utf8_normalize(text, (gssize)length, G_NORMALIZE_ALL_COMPOSE);
    if (!normalized) return NULL;
    char *folded = g_utf8_casefold(normalized, -1);
    g_free(normalized);
    return folded;
}
void help_text_free(void *text) { g_free(text); }
int help_word(uint32_t code) {
    GUnicodeType type = g_unichar_type((gunichar)code);
    return code == '_' || g_unichar_isalnum((gunichar)code) ||
        type == G_UNICODE_LETTER_NUMBER || type == G_UNICODE_OTHER_NUMBER;
}
/* Cursor positions from Pango keep composed/decomposed clusters together.
 * Caller verifies the resulting mapping against whole-string normalization.
 */
int help_graphemes(const char *text, size_t length, size_t *out, size_t cap) {
    if (!text || !out || length > MAX_TEXT ||
        !g_utf8_validate(text, (gssize)length, NULL)) return -1;
    glong chars = g_utf8_strlen(text, (gssize)length);
    if (chars < 0 || chars >= INT_MAX || cap < (size_t)chars + 1) return -1;
    PangoLogAttr *attrs = g_try_new0(PangoLogAttr, (size_t)chars + 1);
    if (!attrs) return -1;
    pango_get_log_attrs(text, (int)length, 0, pango_language_from_string("und"),
                        attrs, (int)chars + 1);
    int count = 0;
    const char *p = text;
    for (glong i = 0; i <= chars; ++i) {
        if (i == 0 || i == chars || attrs[i].is_cursor_position)
            out[count++] = (size_t)(p - text);
        if (i < chars) p = g_utf8_next_char(p);
    }
    g_free(attrs);
    return count;
}
