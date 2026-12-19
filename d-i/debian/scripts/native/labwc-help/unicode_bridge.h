#ifndef LABWC_HELP_UNICODE_BRIDGE_H
#define LABWC_HELP_UNICODE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
char *help_normalize(const char *text, size_t length);
void help_text_free(void *text);
int help_word(uint32_t code);
int help_graphemes(const char *text, size_t length, size_t *boundaries, size_t capacity);
#endif
