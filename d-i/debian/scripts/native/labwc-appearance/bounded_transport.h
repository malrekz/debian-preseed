#ifndef APPEARANCE_BOUNDED_TRANSPORT_H
#define APPEARANCE_BOUNDED_TRANSPORT_H
#include <stddef.h>
#include <stdint.h>

#define AP_TRANSPORT_UNKNOWN (-4097)

/* These are worker-only primitives, not an executable-selection protocol.
 * All argv and envp entries must be assembled by the native caller. */
int ap_read_request(int fd, char *bytes, size_t limit, size_t *length, int timeout_ms);
int ap_capture_command(char *const argv[], char *const envp[],
    const char *input, size_t input_len, char *out, size_t *out_len,
    char *err, size_t *err_len, size_t output_limit, int timeout_ms,
    int *exit_status);
int ap_account_home(uint32_t uid, char *home, size_t capacity);
#endif
