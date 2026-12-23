-- Common HEV defaults apply only to HEV, then typed driver settings, tuning, and strategy overrides.
-- All HEV strategies use one private SOCKS5 service. Kernel-direct, kernel-fast and Tor do not start 3proxy.
-- TPROXY processes and workers per process are independent; process count > 1 derives stable flow distribution.
-- cpu_affinity is a broker-only pool: auto selects available CPUs, or supply an explicit array of logical CPU IDs.
-- Exact requested worker slots are allocated without overlap across retained HEV instances; no silent count reduction.
-- Kernel-fast is explicitly selected host-network transport, with reduced isolation, no private netns/veth, HEV or SOCKS5.
-- TCP socket_tuning sets explicit BBR, TCP_NODELAY and TCP_NOTSENT_LOWAT on new outbound TCP sockets through verified BPF hooks.
-- Network profiles request caching; firewall.lua owns all global eligibility, security and mechanism settings.
-- Tunnel bulk/offload is optional pending validation. Veth offloads and queue settings belong only in veth.lua.

return {
    schema = 2,
    defaults = {
        udp = {
            receive_buffer_bytes = 1048576,
            copy_buffers = 10,
        },
        timeouts = {
            connect_ms = 10000,
            tcp_idle_ms = 300000,
            udp_idle_ms = 60000,
        },
        logging = {
            level = "warn",
        },
    },
    drivers = {
        ["hev-socks5-tproxy"] = {
            enabled = true,
            tcp = {
                fast_open = false,
            },
        },
        ["hev-socks5-tunnel"] = {
            enabled = true,
            interface = {
                multi_queue = false,
                offload = {
                    tso = false,
                    uso = false,
                },
            },
            tcp = {
                buffer_bytes = 65536,
            },
            udp = {
                new_session_timeout_ms = 10000,
            },
        },
        ["kernel-direct"] = {
            enabled = true,
        },
        ["kernel-fast"] = {
            enabled = true,
            socket_tuning = {
                tcp = {
                    congestion_control = "bbr",
                    nodelay = true,
                    notsent_lowat_bytes = 16384,
                },
            },
        },
        tor = {
            enabled = true,
        },
    },
    tuning = {
        high_concurrency = {
            udp = {
                receive_buffer_bytes = 4194304,
                copy_buffers = 32,
            },
        },
    },
    backends = {
        ["hev-socks5-tproxy"] = {
            driver = "hev-socks5-tproxy",
            cpu_affinity = "auto",
            parallelism = {
                processes = 1,
                workers = 1,
            },
        },
        ["hev-socks5-tunnel"] = {
            driver = "hev-socks5-tunnel",
            cpu_affinity = "auto",
        },
        ["hev-socks5-tproxy-high-concurrency"] = {
            driver = "hev-socks5-tproxy",
            cpu_affinity = "auto",
            tuning = "high_concurrency",
            parallelism = {
                processes = 2,
                -- Keep both processes, reduce workers per process to fit available CPU slots.
                -- Without this opt-in the configured count is mandatory.
                workers = 4,
                adaptive_workers = true,
            },
        },
        ["hev-socks5-tunnel-bulk"] = {
            enabled = false,
            driver = "hev-socks5-tunnel",
            cpu_affinity = "auto",
            tuning = "high_concurrency",
            interface = {
                multi_queue = true,
                offload = {
                    tso = true,
                    uso = true,
                },
            },
        },
        ["kernel-direct"] = {
            driver = "kernel-direct",
        },
        ["kernel-fast"] = {
            driver = "kernel-fast",
        },
        tor = {
            driver = "tor",
        },
    },
}
