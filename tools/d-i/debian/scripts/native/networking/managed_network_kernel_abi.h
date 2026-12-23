#ifndef MANAGED_NETWORK_KERNEL_ABI_H
#define MANAGED_NETWORK_KERNEL_ABI_H

#include <stdint.h>

/* Netlink receipts shared by the broker and its Nim adapters. */
struct mb_private_route {
    uint32_t family, role, table, priority, mark, mask, index;
    uint8_t gateway[16];
};

struct mb_ula_route_owner {
    uint32_t index, routed;
    uint8_t gateway[16], transit[16];
};

struct mb_host_fact {
    uint32_t family, kind, bits, index, ready;
    uint8_t address[16];
};

struct mb_ct_startup_tuple {
    uint8_t family, protocol;
    uint16_t port;
    uint8_t address[16];
};

struct mb_ct_startup_relay {
    uint16_t client_port, relay_port;
};

struct mb_ct_startup_policy {
    uint32_t count, relay_count;
    uint16_t control_port, flags;
    uint8_t nat4[4], nat6[16];
    struct mb_ct_startup_tuple tuples[4];
    struct mb_ct_startup_relay relays[2];
};

_Static_assert(sizeof(struct mb_ct_startup_policy) == 120, "startup flow policy ABI");

int mn_retire_forward_flows(int host, const char *name, const char *tag,
                            const char *ipv4, const char *ipv6, const char *router4,
                            const char *router6, int retire, int64_t deadline);
int mn_retire_private_host_flows(int ns, uint64_t dev, uint64_t ino,
                                 const char *table, const char *marker, uint64_t table_handle,
                                 const char *name, const char *tag, int index, int peer,
                                 const char *app4, const char *app6, const char *router4,
                                 const char *router6, const char *nat4, const char *nat6,
                                 int service_only, int retire, int64_t deadline);

#endif
