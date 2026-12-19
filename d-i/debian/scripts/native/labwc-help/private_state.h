#ifndef LABWC_HELP_PRIVATE_STATE_H
#define LABWC_HELP_PRIVATE_STATE_H
#include <stddef.h>

typedef struct help_store HelpStore;
/* Results: read success 0, absent 1, busy 2, rejected 3. All read buffers are
 * owned by the caller and must be released with help_state_free. */
int help_state_open(const char *admitted_home, HelpStore **store);
void help_state_close(HelpStore *store);
int help_state_read(HelpStore *store, char **data, size_t *length);
void help_state_free(void *data);
/* Matches writer.SaveOutcome ordinals. The store is owned by one I/O lane. */
int help_state_commit(HelpStore *store, const char *expected, size_t expected_len,
                      const char *candidate, size_t candidate_len);
#endif
