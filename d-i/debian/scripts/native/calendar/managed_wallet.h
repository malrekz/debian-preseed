#ifndef LC_MANAGED_WALLET_H
#define LC_MANAGED_WALLET_H
#include <stdint.h>
/* Non-interactive exact managed-wallet lookup. The handle never leaves the
 * separately supervised network role. No implicit activation or unlock. */
void *lc_wallet_open(const char *runtime,uint32_t uid,const char *server,const char *username);
int lc_wallet_verify(void *handle);
const char *lc_wallet_password(void *handle);
void lc_wallet_forget(void *handle);
void lc_wallet_close(void *handle);
int lc_wallet_fixture(void);
#endif
