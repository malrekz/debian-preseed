-- Each profile selects one policy defined in firewall.lua. Family requirements inherit defaults.lua.
-- Override either family with families = { ipv6 = "required" }, for example.
-- TCP/UDP/ICMP are independent capabilities; disabled channels omit backend. DNS enables the managed endpoint role.
-- Same HEV backend strategy shares its engine group. Kernel-fast uses host-network sockets without namespace isolation.
-- Shared cgroup BPF provides native socket authorization for every managed owner; it is not forwarding acceleration.
-- Firewall global flowtable capabilities/security and mechanism settings are all in firewall.lua.
-- Names are administrator-defined; new compatible profiles require no code or installer changes.

return {
    schema = 2,
    profiles = {
        browser = {
            firewall = "browser",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "interactive",
        },
        browser_lan = {
            firewall = "browser_lan",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "interactive",
        },
        browser_tun = {
            firewall = "browser",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tunnel",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tunnel",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "interactive",
        },
        general = {
            firewall = "general",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        remote_access = {
            firewall = "remote_access",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        tcp_only = {
            firewall = "https_only",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        tcp_interactive = {
            firewall = "privacy_browser",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy",
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "interactive",
        },
        high_concurrency = {
            firewall = "general",
            enabled = true,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tproxy-high-concurrency",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tproxy-high-concurrency",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "high_concurrency",
        },
        high_concurrency_tun = {
            firewall = "general",
            enabled = false,
            namespace = "proxied",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "hev-socks5-tunnel-bulk",
            },
            udp = {
                enabled = true,
                backend = "hev-socks5-tunnel-bulk",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "high_concurrency",
        },
        direct = {
            firewall = "general",
            enabled = true,
            namespace = "direct",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = true,
                backend = "kernel-direct",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        direct_fast = {
            firewall = "general",
            enabled = true,
            namespace = "direct_fast",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-fast",
            },
            udp = {
                enabled = true,
                backend = "kernel-fast",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "high_concurrency",
        },
        direct_routed = {
            firewall = "general",
            enabled = true,
            namespace = "direct_routed",
            flowtable = {
                enabled = true,
                tcp = true,
                udp = true,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = true,
                backend = "kernel-direct",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "high_concurrency",
        },
        direct_tcp = {
            firewall = "https_only",
            enabled = true,
            namespace = "direct",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        direct_high_concurrency = {
            firewall = "general",
            enabled = false,
            namespace = "direct",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = true,
                backend = "kernel-direct",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
            limits = "high_concurrency",
        },
        direct_diagnostics = {
            firewall = "diagnostics",
            enabled = false,
            namespace = "direct",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = true,
                backend = "kernel-direct",
            },
            icmp = {
                enabled = true,
                backend = "kernel-direct",
            },
            dns = {
                enabled = true,
            },
        },
        container = {
            firewall = "general",
            enabled = true,
            namespace = "container",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = true,
                backend = "kernel-direct",
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        container_tcp = {
            firewall = "https_only",
            enabled = true,
            namespace = "container",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "kernel-direct",
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = true,
            },
        },
        tor = {
            firewall = "tor",
            enabled = true,
            namespace = "tor",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = true,
                backend = "tor",
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = false,
            },
            limits = "interactive",
        },
        isolated = {
            firewall = "isolated",
            enabled = true,
            namespace = "isolated",
            flowtable = {
                enabled = false,
                tcp = false,
                udp = false,
            },
            tcp = {
                enabled = false,
            },
            udp = {
                enabled = false,
            },
            icmp = {
                enabled = false,
            },
            dns = {
                enabled = false,
            },
            limits = "offline",
        },
    },
}
