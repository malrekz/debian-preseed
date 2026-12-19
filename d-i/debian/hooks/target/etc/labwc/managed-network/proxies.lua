-- One global SOCKS5 server driver and selected service. All HEV clients resolve this service automatically.
-- Per-active-identity/generation private 3proxy instance; 127.0.0.1 is inside the private egress namespace, never the application or host namespace.
-- authentication = "username_password" selects automatic broker-generated ephemeral credentials.
-- Generate one unique pair per private proxy instance using native kernel randomness; reuse only that verified live instance.
-- All compatible HEV processes/workers in that instance use its one private 3proxy listener and credential pair.
-- No usernames/passwords in Lua, environment, installer placeholders, persistent files or application configuration.
-- Stage matching HEV/3proxy private runtime configs, require authentication readiness, revoke and clean up on retirement.
-- local_http is optional, disabled by default, separate admin owner with its own credentials, not a workload backend.
-- All ACLs are compiled from firewall.lua, all quotas from limits.lua. Never fall back to direct if service is unavailable.

-- Optional administrator-owned qualification_targets table:
--   tcp_ipv4 = { address = "<canonical numeric IPv4>", port = <TCP test port> },
--   tcp_ipv6 = { address = "<canonical numeric IPv6>", port = <TCP test port> },
--   udp_ipv4 = { address = "<canonical numeric IPv4>", port = <UDP echo port> },
--   udp_ipv6 = { address = "<canonical numeric IPv6>", port = <UDP echo port> },
-- Supply only endpoints authorized for active testing; the exact selected
-- firewall profile must also permit each tuple. There are deliberately no
-- public or inferred default endpoints. Missing active lanes fail closed.
return {
    schema = 2,
    driver = "3proxy",
    service = "local_socks5",
    defaults = {
        timeouts = {
            byte_short_seconds = 1,
            byte_long_seconds = 5,
            string_short_seconds = 30,
            string_long_seconds = 60,
            connection_short_seconds = 180,
            connection_long_seconds = 900,
            dns_seconds = 15,
            chain_seconds = 60,
            connect_seconds = 15,
            connectback_seconds = 5,
        },
        logging = {
            connection_summaries = false,
        },
    },
    services = {
        local_socks5 = {
            enabled = true,
            protocol = "socks5",
            listen = {
                address = "127.0.0.1",
                port = 3129,
            },
            authentication = "username_password",
        },
        local_http = {
            enabled = false,
            protocol = "http",
            listen = {
                address = "127.0.0.1",
                port = 3128,
            },
            authentication = "username_password",
        },
    },
}
