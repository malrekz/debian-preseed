/* Fake NVML ABI for an isolated, non-GPU guest. Never installed.
 * No device operations: all state is held in two in-memory GPU records. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct gpu { unsigned power, memory, graphics; const char *uuid; };
static struct gpu gpus[] = {
    {100000, 100, 300, "GPU-fixture-0001"},
    {100000, 100, 300, "GPU-fixture-0002"}
};
int ht_fixture_nvml(void) { return 20261207; }
static int mode(const char *s) {
    const char *v=getenv("HT_NVML_FIXTURE_MODE");
    return v && !strcmp(v,s);
}
static void trace(const char *s) {
    const char *path=getenv("HT_NVML_FIXTURE_TRACE");
    if (path) { FILE *f=fopen(path,"a"); if(f) {fputs(s,f);fputc('\n',f);fclose(f);} }
}
int nvmlInit_v2(void) { trace("init"); return 0; }
int nvmlShutdown(void) { trace("shutdown"); return 0; }
int nvmlDeviceGetCount_v2(unsigned *n) { *n=2; return 0; }
int nvmlDeviceGetHandleByIndex_v2(unsigned i, void **h) {
    if(i>=2)return 2;
    *h=&gpus[i];return 0;
}
int nvmlDeviceGetUUID(void *h,char *v,unsigned n) {
    struct gpu *g=h;
    if(strlen(g->uuid)>=n)return 2;
    strcpy(v,g->uuid);return 0;
}
int nvmlDeviceGetTemperature(void *h,unsigned domain,unsigned *v) {
    if(domain)return 2;
    if(h==&gpus[1] && mode("partial-temperature"))return 3;
    *v=h==&gpus[1]?72:85;return 0;
}
int nvmlDeviceGetPowerManagementLimitConstraints(void *h,unsigned *lo,unsigned *hi) {
    (void)h;*lo=50000;*hi=150000;return 0;
}
int nvmlDeviceGetPowerManagementDefaultLimit(void *h,unsigned *v) {(void)h;*v=100000;return 0;}
int nvmlDeviceGetPowerManagementLimit(void *h,unsigned *v) {*v=((struct gpu*)h)->power;return 0;}
int nvmlDeviceSetPowerManagementLimit(void *h,unsigned v) {
    trace("set-power");((struct gpu*)h)->power=v;return 0;
}
int nvmlDeviceGetSupportedMemoryClocks(void *h,unsigned *n,unsigned *v) {
    (void)h;if(*n<2)return 2;*n=2;v[0]=100;v[1]=200;return 0;
}
int nvmlDeviceGetSupportedGraphicsClocks(void *h,unsigned memory,unsigned *n,unsigned *v) {
    (void)h;if(*n<2 || (memory!=100 && memory!=200))return 2;
    *n=2;v[0]=300;v[1]=400;return 0;
}
int nvmlDeviceGetApplicationsClock(void *h,unsigned domain,unsigned *v) {
    struct gpu *g=h;if(domain!=0 && domain!=2)return 2;
    *v=domain==2?g->memory:g->graphics;return 0;
}
int nvmlDeviceGetDefaultApplicationsClock(void *h,unsigned domain,unsigned *v) {
    (void)h;if(domain!=0 && domain!=2)return 2;
    *v=domain==2?100:300;return 0;
}
int nvmlDeviceSetApplicationsClocks(void *h,unsigned mem,unsigned gr) {
    struct gpu *g=h;
    if(mem==200 && gr==400) {
        trace("set-max");
        if(mode("deny"))return 4;
        if(mode("changed-rejection")) {g->memory=200;g->graphics=300;return 2;}
        if(mode("false-success"))return 0;
        return 2;
    }
    trace("set-lower");
    g->memory=mem;g->graphics=gr;return 0;
}
int nvmlDeviceResetApplicationsClocks(void *h) {
    struct gpu *g=h;trace("reset");g->memory=100;g->graphics=300;return 0;
}
