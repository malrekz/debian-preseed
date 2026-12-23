## Guest-only namespace and TUN lifetime fixture. Never staged on the target.
## Linux TUN boundary for a one-shot, single-threaded egress owner.
## The application namespace never receives the WAN lease. The egress owner
## enters the application's owning user namespace, creates a distinct netns,
## and subsequently opens the app TUN from that netns. No namespace name,
## host route, global sysctl, persistent interface or process lookup is used.
##
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native tunnel boundary target".}

const tunnelInterface* = "labwc-tun"
const procNet = "__INSTALLER_PATH_DIR_PROC__/self/ns/net"
const procUser = "__INSTALLER_PATH_DIR_PROC__/self/ns/user"
const tunDevice = "__INSTALLER_PATH_DIR_DEV__/net/tun"
const procSys = "__INSTALLER_PATH_DIR_PROC__/sys/net/"

{.emit: """
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/if_tun.h>
#include <linux/nsfs.h>
#include <net/if.h>
#include <net/route.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* All namespaces are pinned by open descriptors. Names, path strings from
 * callers and guessed PIDs do not constitute a namespace identity. */
static int tb_same(int a, int b) {
    struct stat x, y;
    if (a < 0 || b < 0 || fstat(a, &x) || fstat(b, &y)) return -1;
    return x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}
static int tb_namespace(int fd, int type) {
    return fd >= 3 && ioctl(fd, NS_GET_NSTYPE) == type;
}
static int tb_owner(int fd) {
    if (!tb_namespace(fd, CLONE_NEWNET)) return -1;
    int owner = ioctl(fd, NS_GET_USERNS);
    if (owner < 0) return -1;
    if (!tb_namespace(owner, CLONE_NEWUSER) ||
        fcntl(owner, F_SETFD, FD_CLOEXEC)) {
        close(owner);
        return -1;
    }
    return owner;
}
static int tb_only_loopback(void) {
    struct if_nameindex *rows = if_nameindex();
    if (!rows) return 0;
    int ok = 0, count = 0;
    for (struct if_nameindex *p = rows; p->if_index; ++p) {
        ++count;
        if (p->if_name && !strcmp(p->if_name, "lo")) ok = 1;
    }
    if_freenameindex(rows);
    return ok && count == 1;
}
/* Only call in a newly created or descriptor-admitted private netns.
 * No global sysctl is changed. Disable IPv6 on both sides until the
 * broker and packet policy support IPv6 end to end. */
static int tb_disable_ipv6(const char *sys) {
    const char *keys[] = {"ipv6/conf/all/disable_ipv6",
                          "ipv6/conf/default/disable_ipv6"};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
        char path[4096];
        size_t a = strlen(sys), b = strlen(keys[i]);
        if (a + b >= sizeof path) return -1;
        memcpy(path, sys, a);
        memcpy(path + a, keys[i], b + 1);
        int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return -1;
        ssize_t n;
        do { n = write(fd, "1\n", 2); } while (n < 0 && errno == EINTR);
        int saved = errno;
        close(fd);
        errno = saved;
        if (n != 2) return -1;
    }
    return 0;
}
static int tb_egress(int app, const char *net_path, const char *user_path,
                     const char *sys) {
    int current = -1, user = -1, owner = -1, egress = -1;
    uid_t uid = getuid(), uid_owner = (uid_t)-1;
    if (!uid || geteuid() != uid || !tb_namespace(app, CLONE_NEWNET)) return -1;
    current = open(net_path, O_RDONLY | O_CLOEXEC);
    user = open(user_path, O_RDONLY | O_CLOEXEC);
    if (!tb_namespace(current, CLONE_NEWNET) ||
        !tb_namespace(user, CLONE_NEWUSER) || tb_same(app, current) != 0)
        goto denied;
    owner = tb_owner(app);
    /* NS_GET_OWNER_UID is expressed in the caller's user namespace. The
     * existing veth broker independently checks this same owner contract. */
    if (owner < 0 || tb_same(owner, user) != 0 ||
        ioctl(owner, NS_GET_OWNER_UID, &uid_owner) || uid_owner != uid ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        goto denied;
    if (setns(owner, CLONE_NEWUSER)) goto denied;
    /* This is an irreversible boundary for this disposable owner. On any
     * later error, terminate rather than continue in an ambiguous namespace. */
    if (unshare(CLONE_NEWNET) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))
        _exit(125);
    egress = open(net_path, O_RDONLY | O_CLOEXEC);
    if (!tb_namespace(egress, CLONE_NEWNET) ||
        tb_same(egress, current) != 0 || tb_same(egress, app) != 0 ||
        !tb_only_loopback() || tb_disable_ipv6(sys)) _exit(125);
    int egress_owner = tb_owner(egress);
    if (egress_owner < 0 || tb_same(egress_owner, owner) != 1) _exit(125);
    close(egress_owner);
    close(owner); close(user); close(current);
    return egress;
denied:
    if (owner >= 0) close(owner);
    if (user >= 0) close(user);
    if (current >= 0) close(current);
    return -1;
}
static void tb_ifreq(struct ifreq *ifr, const char *name) {
    memset(ifr, 0, sizeof *ifr);
    memcpy(ifr->ifr_name, name, strlen(name) + 1);
}
static int tb_up(int sock, const char *name) {
    struct ifreq r;
    tb_ifreq(&r, name);
    if (ioctl(sock, SIOCGIFFLAGS, &r)) return -1;
    r.ifr_flags |= IFF_UP;
    return ioctl(sock, SIOCSIFFLAGS, &r);
}
static int tb_address(int sock, const char *name, unsigned long request,
                      struct in_addr address) {
    struct ifreq r;
    struct sockaddr_in a = {0};
    tb_ifreq(&r, name);
    a.sin_family = AF_INET;
    a.sin_addr = address;
    memcpy(&r.ifr_addr, &a, sizeof a);
    return ioctl(sock, request, &r);
}
static int tb_default(int sock, const char *name) {
    struct rtentry route = {0};
    struct sockaddr_in any = {0};
    any.sin_family = AF_INET;
    memcpy(&route.rt_dst, &any, sizeof any);
    memcpy(&route.rt_genmask, &any, sizeof any);
    route.rt_flags = RTF_UP;
    route.rt_dev = (char *)name;
    /* An existing default route is an admission failure, never replaced. */
    return ioctl(sock, SIOCADDRT, &route);
}
static int tb_tun(int app, int egress, const char *net_path,
                  const char *device, const char *name, const char *address,
                  int mtu, const char *sys) {
    struct in_addr addr;
    char canonical[INET_ADDRSTRLEN];
    int current = -1, app_owner = -1, egress_owner = -1;
    int tun = -1, sock = -1, attached = -1, result = -1;
    struct ifreq r;
    if (!tb_namespace(app, CLONE_NEWNET) || !tb_namespace(egress, CLONE_NEWNET) ||
        tb_same(app, egress) != 0 || mtu < 1280 || mtu > 9000 ||
        strlen(name) >= IFNAMSIZ || inet_pton(AF_INET, address, &addr) != 1 ||
        !inet_ntop(AF_INET, &addr, canonical, sizeof canonical) ||
        strcmp(address, canonical)) return -1;
    uint32_t ip = ntohl(addr.s_addr);
    if (!ip || (ip >> 24) == 127 || (ip >> 24) >= 224) return -1;
    current = open(net_path, O_RDONLY | O_CLOEXEC);
    app_owner = tb_owner(app);
    egress_owner = tb_owner(egress);
    if (tb_same(current, egress) != 1 || app_owner < 0 || egress_owner < 0 ||
        tb_same(app_owner, egress_owner) != 1) goto done;
    if (setns(app, CLONE_NEWNET)) goto done;
    /* Bubblewrap is blocked before payload execution. Reject any other
     * interface, including an unexpected veth. The TUN is not persistent. */
    if (!tb_only_loopback() || tb_disable_ipv6(sys)) goto restore;
    tun = open(device, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (tun < 0) goto restore;
    tb_ifreq(&r, name);
    r.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL;
    if (ioctl(tun, TUNSETIFF, &r)) goto restore;
    tb_ifreq(&r, name);
    if (ioctl(tun, TUNGETIFF, &r) || strcmp(r.ifr_name, name) ||
        (r.ifr_flags & (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_PERSIST |
                        IFF_MULTI_QUEUE | IFF_VNET_HDR)) != (IFF_TUN | IFF_NO_PI))
        goto restore;
    attached = ioctl(tun, TUNGETDEVNETNS);
    if (attached < 0 || tb_same(attached, app) != 1) goto restore;
    sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0 || tb_up(sock, "lo")) goto restore;
    struct in_addr mask = { .s_addr = htonl(UINT32_MAX) };
    if (tb_address(sock, name, SIOCSIFADDR, addr) ||
        tb_address(sock, name, SIOCSIFNETMASK, mask)) goto restore;
    tb_ifreq(&r, name);
    r.ifr_mtu = mtu;
    if (ioctl(sock, SIOCSIFMTU, &r) || tb_up(sock, name) ||
        tb_default(sock, name)) goto restore;
    result = tun;
restore:
    if (attached >= 0) close(attached);
    if (sock >= 0) close(sock);
    if (result < 0 && tun >= 0) close(tun);
    /* The data-plane sockets must always originate in egress. Never return
     * to application code or a proxy with an uncertain current namespace. */
    if (setns(egress, CLONE_NEWNET)) _exit(125);
    int restored = open(net_path, O_RDONLY | O_CLOEXEC);
    if (tb_same(restored, egress) != 1) _exit(125);
    close(restored);
done:
    if (app_owner >= 0) close(app_owner);
    if (egress_owner >= 0) close(egress_owner);
    if (current >= 0) close(current);
    return result;
}

static int tb_drop(void) {
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {{0}, {0}};
    /* Remove ambient and bounding capabilities while CAP_SETPCAP is still
     * available. Unknown capability numbers are outside the kernel ABI. */
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)) return -1;
    for (unsigned i = 0; i < 64; ++i) {
        if (prctl(PR_CAPBSET_DROP, i, 0, 0, 0) && errno != EINVAL) return -1;
    }
    if (syscall(SYS_capset, &h, d) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return -1;
    memset(d, 0, sizeof d);
    if (syscall(SYS_capget, &h, d)) return -1;
    return d[0].effective || d[0].permitted || d[0].inheritable ||
           d[1].effective || d[1].permitted || d[1].inheritable ? -1 : 0;
}
""".}

proc createRaw(app: cint; netPath, userPath, sys: cstring): cint
  {.importc: "tb_egress", nodecl.}
proc tunRaw(app, egress: cint; netPath, device, name, address: cstring;
            mtu: cint; sys: cstring): cint {.importc: "tb_tun", nodecl.}
proc dropRaw(): cint {.importc: "tb_drop", nodecl.}

proc createEgressNamespace*(appNamespace: cint): cint =
  ## Must execute in a dedicated worker, before any network socket is
  ## created. On success the worker is in the new egress/user namespace.
  result = createRaw(appNamespace, procNet, procUser, procSys)
  if result < 0:
    raise newException(ValueError, "tunnel egress namespace admission failed")

proc attachApplicationTun*(appNamespace, egressNamespace: cint;
                           address: string; mtu: int): cint =
  ## Call after the independently authenticated egress lease supplies the
  ## address. The same address is safe in the two disconnected namespaces.
  if address.len notin 7..15 or '\0' in address or mtu notin 1280..9000:
    raise newException(ValueError, "invalid tunnel address or MTU")
  result = tunRaw(appNamespace, egressNamespace, procNet, tunDevice,
                  tunnelInterface, address.cstring, cint(mtu), procSys)
  if result < 0:
    raise newException(IOError, "cannot attach isolated application TUN")

proc dropTunnelCapabilities*() =
  ## Final, irreversible admission before a packet engine or SOCKS worker
  ## executes. The caller must close both namespace descriptors and retain
  ## only its owned TUN descriptor and authenticated lifecycle channels.
  if dropRaw() != 0:
    raise newException(IOError, "cannot remove tunnel capabilities")
