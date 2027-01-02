/* Bounded GLib asynchronous transport only. No configuration or GTK
 * widget access in the task thread and no arbitrary executable selector. */
#include "editor_async.h"
#include "bounded_transport.h"
#include <gio/gio.h>
#include <string.h>
#include <unistd.h>

#define INPUT_LIMIT (4U * 1024U * 1024U)
#define OUTPUT_LIMIT (8U * 1024U * 1024U + 1U)

struct editor_job {
    char *worker, *input, *output, *diagnostics;
    size_t input_len, output_len, diagnostic_len;
    int mutation, transport, status;
    ap_editor_callback callback;
    void *data;
};

static void free_job(gpointer ptr) {
    struct editor_job *job = ptr;
    g_free(job->worker);
    g_free(job->input);
    g_free(job->output);
    g_free(job->diagnostics);
    g_free(job);
}

static void run_job(GTask *task, gpointer source, gpointer task_data,
                    GCancellable *cancellable) {
    (void)source;
    (void)cancellable;
    struct editor_job *job = task_data;
    char *argv[] = {job->worker, NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    job->transport = ap_capture_command(argv, env, job->input, job->input_len,
        job->output, &job->output_len, job->diagnostics, &job->diagnostic_len,
        OUTPUT_LIMIT, job->mutation ? 900000 : 60000, &job->status);
    g_task_return_boolean(task, TRUE);
}

static void job_done(GObject *source, GAsyncResult *result, gpointer data) {
    (void)source;
    (void)data;
    GTask *task = G_TASK(result);
    struct editor_job *job = g_task_get_task_data(task);
    if (!g_task_propagate_boolean(task, NULL)) job->transport = -4097;
    job->callback(job->transport, job->status, job->output, job->output_len,
                  job->diagnostics, job->diagnostic_len, job->data);
}

int ap_editor_start(const char *worker, const char *input, size_t length,
                    int mutation, ap_editor_callback callback, void *data) {
    if (getuid() == 0 || getuid() != geteuid() || !worker || !input || !callback ||
        worker[0] != '/' || strnlen(worker, 4097) > 4096 ||
        !g_str_has_suffix(worker, "/labwc-appearance-editor-worker") ||
        !length || length > INPUT_LIMIT || (mutation != 0 && mutation != 1))
        return 0;
    struct editor_job *job = g_try_new0(struct editor_job, 1);
    if (!job) return 0;
    job->worker = g_strdup(worker);
    job->input = g_try_malloc(length);
    job->output = g_try_malloc(OUTPUT_LIMIT);
    job->diagnostics = g_try_malloc(OUTPUT_LIMIT);
    if (!job->worker || !job->input || !job->output || !job->diagnostics) {
        free_job(job);
        return 0;
    }
    memcpy(job->input, input, length);
    job->input_len = length;
    job->mutation = mutation;
    job->callback = callback;
    job->data = data;
    job->status = -1;
    GTask *task = g_task_new(NULL, NULL, job_done, NULL);
    g_task_set_task_data(task, job, free_job);
    /* No cancellation on window closure: the durable transaction must
     * finish or leave recovery evidence. The application owns the hold. */
    g_task_run_in_thread(task, run_job);
    g_object_unref(task);
    return 1;
}
