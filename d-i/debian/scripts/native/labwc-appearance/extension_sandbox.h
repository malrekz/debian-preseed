#ifndef AP_EXTENSION_SANDBOX_H
#define AP_EXTENSION_SANDBOX_H

/* Standalone ordinary-account process only. Does not return after entering
 * the irreversible syscall filter. No caller/GTK/privileged helper may link
 * this evaluator into its own address space. */
void ap_extension_run(void);

#endif
