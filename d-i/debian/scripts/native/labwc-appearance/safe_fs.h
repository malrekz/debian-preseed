#ifndef APPEARANCE_SAFE_FS_H
#define APPEARANCE_SAFE_FS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

/* Negative Linux errno values represent pre-publication errors. These
 * separate statuses are not errno values. Once a rename/unlink has occurred,
 * an unconfirmed fsync is an unknown durable outcome, never a safe retry. */
#define AP_FS_CONFLICT (-4096)
#define AP_FS_UNCERTAIN (-4097)
#define AP_FS_BUSY (-4098)
#define AP_FS_MISSING 1
/* Admission flag, separate from the optional exact permission bits. */
#define AP_READ_NONEXEC 010000u

int ap_tree_open(const char *absolute, uint32_t uid, int private_root);
int ap_tree_verify_root(int root, uint32_t uid, int private_root);
int ap_tree_verify_mode(int root, uint32_t uid, unsigned mode);
int ap_tree_open_child(int root, uint32_t uid, const char *leaf);
int ap_tree_read(int root, uint32_t uid, const char *relative, size_t limit,
                 unsigned exact_mode, char **data, size_t *length);
void ap_tree_free(void *data);
/* Same pinned-parent read and stat identity used by both transaction owners. */
int ap_read_observed(int parent, uint32_t uid, const char *leaf, size_t limit,
                     unsigned exact_mode, char **data, size_t *length, struct stat *identity);
enum ap_temp_namespace { AP_TEMP_MANAGED, AP_TEMP_STATE };
typedef int (*ap_commit_guard)(void *context);
/* Replace one existing/absent named image under its caller-owned lease.
 * A guard returns nonzero if the lease or directory identity changed.
 * Negative errno is pre-publication, CONFLICT is stale authority and
 * UNCERTAIN must never be retried automatically. */
int ap_replace_observed(int parent, uint32_t uid, const char *leaf,
                        int present, const struct stat *observed,
                        const char *candidate, size_t length, unsigned mode,
                        int preserve_group, enum ap_temp_namespace names,
                        ap_commit_guard guard, void *context, struct stat *committed);
int ap_tree_probe_size(int root, uint32_t uid, const char *relative, size_t limit, uint64_t *size);
int ap_tree_mkdir(int root, uint32_t uid, const char *relative);
int ap_tree_lock(int root, uint32_t uid, const char *relative, int *parent_out);
int ap_tree_lock_verify(int parent, int held, uint32_t uid, const char *leaf);
int ap_tree_lock_verify_for(int root, int parent, int held, uint32_t uid, const char *relative);
int ap_tree_replace(int root, uint32_t uid, const char *relative,
                    int expected_present, const char *expected, size_t expected_len,
                    int candidate_present, const char *candidate, size_t candidate_len,
                    unsigned mode, int preserve_mode);

/* Bounded leaf inventory and kernel-generated transaction identity. */
int ap_tree_list_leaves(int root, uint32_t uid, size_t limit,
                        char *bytes, size_t capacity, size_t *length);
int ap_random_token(char *bytes, size_t capacity);

#endif
