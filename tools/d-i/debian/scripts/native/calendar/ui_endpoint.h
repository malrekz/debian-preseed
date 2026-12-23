#ifndef LC_UI_ENDPOINT_H
#define LC_UI_ENDPOINT_H
#include <stdint.h>
/* Adopts an existing service-manager-owned socket; never binds or unlinks. */
void *lc_ui_listener_adopt(int fd,const char *runtime,uint32_t uid);
int lc_ui_listener_fd(void *listener);
int lc_ui_listener_verify(void *listener);
void lc_ui_listener_close(void *listener);
/* >=0: owned accepted FD; -1: failed identity/IO; -2: no pending peer;
 * -3: rejected peer. */
int lc_ui_listener_accept(void *listener);
/* 1: enforcing popup, 2: enforcing full UI, 0: unknown/denied. */
int lc_ui_peer_role(int fd);
#endif
