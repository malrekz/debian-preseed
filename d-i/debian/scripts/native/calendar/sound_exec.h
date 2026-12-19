#ifndef LC_SOUND_EXEC_H
#define LC_SOUND_EXEC_H
#include <stdint.h>
/* Direct replacement by the exact packaged player; returns only on error. */
int lc_sound_exec(const char *player,const char *asset,const char *home,
                  const char *runtime,uint32_t uid);
#endif
