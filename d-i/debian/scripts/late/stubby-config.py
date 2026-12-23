#!/usr/bin/python3 -IB
"""Validate installer DNS trust and publish Stubby's configuration in the target.

Public certificates authenticate a preconfigured identity; SAN discovery never
selects an arbitrary identity supplied by a remote endpoint. No DNS queries or
service starts are performed. Custom trust remains local to Stubby.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import tempfile
import time

PUBLIC_CA = '__INSTALLER_PATH_DIR_ETC__/ssl/certs/ca-certificates.crt'
CUSTOM_CA = '__INSTALLER_PATH_DIR_ETC_STUBBY__/ca/upstream-custom.pem'
OUTPUT = Path('__INSTALLER_PATH_DIR_ETC_STUBBY__/stubby.yml')
DNS_POLICY_OUTPUT = Path('__INSTALLER_PATH_DIR_ETC__/labwc/managed-network/dns.lua')
UPSTREAM_BLOCK_TOKEN = '  __INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__'


def read_owned(path: Path, limit: int) -> bytes:
    for parent in reversed(path.parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
            raise ValueError('untrusted DNS configuration input directory')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError('DNS configuration input must be a root-owned regular file without shared writes')
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError('DNS configuration input exceeds its size limit')
    return value


def hostname(value: str) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= 253
            and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                    for label in value.split('.')))


def parse_policy(raw: bytes) -> tuple[dict[str, str], list[dict]]:
    values: dict[str, str] = {}
    for line in raw.decode('ascii').splitlines():
        key, separator, value = line.partition('=')
        if not separator or not re.fullmatch(r'[A-Z][A-Z0-9_]*', key) or key in values:
            raise ValueError('invalid DNS placeholder map')
        values[key] = value
    custom = values['SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE']
    if custom not in ('true', 'false'):
        raise ValueError('invalid custom CA mode')
    if values['SYSTEM_DNS_UPSTREAM_TLS_CA_FILE'] != (CUSTOM_CA if custom == 'true' else PUBLIC_CA):
        raise ValueError('unexpected Stubby CA destination')
    upstreams = json.loads(values['SYSTEM_NAMESERVERS_UPSTREAMS_JSON'])
    if not isinstance(upstreams, list) or not 1 <= len(upstreams) <= 6:
        raise ValueError('invalid DNS upstream count')
    order = []
    names = {}
    endpoints = set()
    families = set()
    for upstream in upstreams:
        if not isinstance(upstream, dict) or set(upstream) != {'dns_index', 'address_data', 'tls_port', 'tls_auth_name'}:
            raise ValueError('invalid DNS upstream record')
        index, port, name = upstream['dns_index'], upstream['tls_port'], upstream['tls_auth_name']
        if not isinstance(upstream['address_data'], str) or len(upstream['address_data']) > 45:
            raise ValueError('DNS upstream address must be a numeric IP string')
        address = ipaddress.ip_address(upstream['address_data'])
        if (type(index) is not int or not 1 <= index <= 3 or type(port) is not int or not 1 <= port <= 65535
                or not hostname(name) or address.is_unspecified or address.is_multicast):
            raise ValueError('invalid DNS endpoint or TLS identity')
        if index in names and names[index] != name:
            raise ValueError('DNS address families have different TLS identities')
        if str(address) in endpoints:
            raise ValueError('duplicate DNS upstream address')
        if (index, address.version) in families:
            raise ValueError('duplicate DNS upstream address family')
        names[index] = name
        endpoints.add(str(address))
        families.add((index, address.version))
        order.append((index, address.version))
    if order != sorted(order) or order[0][0] != 1:
        raise ValueError('DNS upstream ordering must start with DNS1, IPv4 before IPv6')
    if custom == 'true' and len(set(names.values())) != 1:
        raise ValueError('custom CA mode requires one shared TLS SAN hostname')
    return values, upstreams


def custom_ca(raw: bytes, *, now: float | None = None) -> bytes:
    """Accept a PEM CA bundle or one DER CA; reject keys and other payloads."""
    if not raw or len(raw) > 256 * 1024:
        raise ValueError('custom DNS CA must be a bounded X.509 CA certificate or bundle')
    try:
        if raw.lstrip().startswith(b'-----BEGIN'):
            pattern = rb'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----'
            blocks = re.findall(pattern, raw)
            if not 1 <= len(blocks) <= 16 or re.sub(pattern, b'', raw).strip():
                raise ValueError('custom DNS CA must contain certificates only, never a private key')
            pem = '\n'.join(block.decode('ascii') for block in blocks) + '\n'
            count = len(blocks)
        else:
            pem = ssl.DER_cert_to_PEM_cert(raw)
            count = 1
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=pem)
        certificates = context.get_ca_certs()
        if len(certificates) != count:
            raise ValueError('custom DNS trust file requires distinct CA certificates with CA constraints')
        current = time.time() if now is None else now
        for certificate in certificates:
            if not ssl.cert_time_to_seconds(certificate['notBefore']) <= current < ssl.cert_time_to_seconds(certificate['notAfter']):
                raise ValueError('custom DNS CA is expired or not yet valid; check the certificate and system clock')
        return pem.encode('ascii')
    except (ssl.SSLError, UnicodeError) as error:
        raise ValueError('custom DNS CA is not a valid X.509 CA certificate') from error


def query_certificate(context: ssl.SSLContext, upstream: dict) -> dict:
    address = ipaddress.ip_address(upstream['address_data'])
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_STREAM) as transport:
        # Numeric addresses avoid bootstrap DNS dependencies and rebinding.
        transport.settimeout(5)
        transport.connect((str(address), upstream['tls_port']))
        with context.wrap_socket(transport, server_hostname=upstream['tls_auth_name']) as tls:
            return tls.getpeercert()


def verify_public(upstreams: list[dict], ca_file: str = PUBLIC_CA) -> None:
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.hostname_checks_common_name = False
    for index in dict.fromkeys(upstream['dns_index'] for upstream in upstreams):
        candidates = [upstream for upstream in upstreams if upstream['dns_index'] == index]
        for upstream in candidates:
            try:
                certificate = query_certificate(context, upstream)
                if not any(kind == 'DNS' for kind, _ in certificate.get('subjectAltName', ())):
                    raise ValueError(f'DNS{index} certificate has no DNS Subject Alternative Name')
            except ssl.SSLCertVerificationError as error:
                raise ValueError(f'DNS{index} certificate failed public CA/SAN authentication; check its configured TLS hostname and system clock') from error
            except OSError:
                # An installer with IPv4-only connectivity can authenticate
                # the resolver via IPv4. Stubby validates each family again
                # at runtime; no unauthenticated endpoint is ever trusted.
                continue
            print(f'event=stubby-upstream dns_index={index} status=ca-san-verified', flush=True)
            break
        else:
            raise ValueError(f'Cannot authenticate DNS{index}: no configured address completed a TLS handshake on the configured port')


def verify_public_for_installation(upstreams: list[dict], mode: str) -> None:
    if mode == 'online':
        verify_public(upstreams)
        return
    if mode not in ('offline', 'prefer-offline'):
        raise ValueError('invalid installation mode')
    # No socket, resolver or HTTP access is needed to validate cached trust
    # material. Runtime Stubby still requires authenticated TLS and the
    # native broker must qualify its actual upstream before admission.
    pem = read_owned(Path(PUBLIC_CA), 2 * 1024 * 1024).decode('ascii')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    if not context.get_ca_certs():
        raise ValueError('public DNS CA bundle contains no trust anchors')
    print('event=stubby-upstream status=local-trust-verified peer-authentication=deferred-to-runtime', flush=True)


def render(template: str, values: dict[str, str], upstreams: list[dict]) -> bytes:
    block = '\n\n'.join('\n'.join((
        '  - address_data: ' + json.dumps(upstream['address_data']),
        '    tls_port: ' + str(upstream['tls_port']),
        '    tls_auth_name: ' + json.dumps(upstream['tls_auth_name']),
    )) for upstream in upstreams)
    # This exact token is the only deferred grammar accepted by the typed
    # Stubby consumer.  Keep it explicit so generic publication cannot mistake
    # a constructed prefix for an owned installer placeholder.
    if template.count(UPSTREAM_BLOCK_TOKEN) != 1 or template.splitlines().count(UPSTREAM_BLOCK_TOKEN) != 1:
        raise ValueError('Stubby template requires one upstream block placeholder')
    template = template.replace(UPSTREAM_BLOCK_TOKEN, block)
    replacements = {
        '__INSTALLER_SYSTEM_DNS_UPSTREAM_TLS_CA_FILE__': values['SYSTEM_DNS_UPSTREAM_TLS_CA_FILE'],
        '__INSTALLER_APP_VETH_TLS_HOST_ADDRESS__': values['APP_VETH_TLS_HOST_ADDRESS'],
        '__INSTALLER_APP_VETH_TLS_HOST_PORT__': values['APP_VETH_TLS_HOST_PORT'],
    }
    for token, value in replacements.items():
        if template.count(token) != 1:
            raise ValueError('Stubby template requires exactly one field: ' + token)
        if token == '__INSTALLER_APP_VETH_TLS_HOST_ADDRESS__' and not ipaddress.IPv4Address(value).is_loopback:
            raise ValueError('Stubby listener must be loopback')
        if token == '__INSTALLER_APP_VETH_TLS_HOST_PORT__' and (not value.isdecimal() or not 1024 <= int(value) <= 65535):
            raise ValueError('invalid Stubby listener port')
        template = template.replace(token, value)
    if '__INSTALLER_' in template or re.search(r'__[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*__', template):
        raise ValueError('unresolved Stubby template placeholder')
    return template.encode('utf-8')


def directory(path: Path) -> None:
    for parent in [*reversed(path.parents), path]:
        if not parent.exists():
            parent.mkdir(mode=0o755)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('untrusted Stubby configuration destination directory')


def publish(path: Path, data: bytes) -> None:
    directory(path.parent)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
            raise ValueError('untrusted Stubby configuration destination')
    fd, name = tempfile.mkstemp(prefix='.installer-stubby-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), 0o644)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


# Fresh native configuration is initialized from the eight authored source
# templates, never from an existing installed network stack. The installer
# has no reason to translate old profiles or snapshot old service files.
NETWORK_SOURCES = (
    'defaults.lua', 'profiles.lua', 'backends.lua', 'proxies.lua.tmpl',
    'firewall.lua.tmpl', 'dns.lua.tmpl', 'veth.lua.tmpl', 'limits.lua',
)
NETWORK_VERIFIER = Path('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-network-validate')


def render_initial_network(sources: dict[str, str], raw_map: bytes) -> dict[str, bytes]:
    """Render the canonical initial schema-2 graph with existing validated inputs."""
    if set(sources) != set(NETWORK_SOURCES):
        raise ValueError('fresh managed-network input must contain exactly eight source templates')
    values, upstreams = parse_policy(raw_map)
    required = {
        'APP_VETH_IPV4_CIDR', 'APP_VETH_MAX_LEASES',
        'APP_VETH_HOST_INTERFACE_PREFIX', 'APP_VETH_HOST_INTERFACE_SUFFIX',
        'APP_VETH_PEER_INTERFACE_SUFFIX', 'APP_VETH_NAMESPACE_INTERFACE',
        'APP_VETH_DNS_ADDRESS', 'APP_VETH_TLS_HOST_ADDRESS',
        'APP_VETH_TLS_HOST_PORT', 'APP_VETH_DNS_HOST_ADDRESS',
        'APP_VETH_DNS_HOST_PORT', 'SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE',
        'SYSTEM_DNS_UPSTREAM_TLS_CA_FILE', 'SYSTEM_NAMESERVERS_UPSTREAMS_JSON',
        'SYSTEM_DNS_CACHE_SIZE', 'SYSTEM_DNS_CACHE_MIN_TTL',
        'LABWC_QBITTORRENT_ETHERNET_PORT', 'LABWC_QBITTORRENT_WIFI_PORT',
        'MANAGED_NETWORK_PROXY_DRIVER',
    }
    if set(values) != required:
        raise ValueError('fresh managed-network initializer requires exactly the validated scalar inputs')

    if values['MANAGED_NETWORK_PROXY_DRIVER'] not in ('hev-socks5-server', '3proxy'):
        raise ValueError('invalid managed-network proxy driver')

    def number(key: str, low: int, high: int) -> str:
        value = values[key]
        if not re.fullmatch(r'[0-9]{1,7}', value) or not low <= int(value) <= high:
            raise ValueError('invalid managed-network integer: ' + key)
        return str(int(value))

    def address(key: str, *, listener: bool = False) -> str:
        value = values[key]
        ip = ipaddress.IPv4Address(value)
        if str(ip) != value or (listener and not ip.is_loopback):
            raise ValueError('invalid managed-network address: ' + key)
        if not listener and not any(ip in block for block in PRIVATE_V4):
            raise ValueError('managed DNS endpoint must be private')
        return value

    def interface(key: str, suffix: bool = False) -> str:
        value = values[key]
        pattern = r'-[a-z][a-z0-9]{0,8}' if suffix else r'[a-z][a-z0-9]{0,14}'
        if not re.fullmatch(pattern, value):
            raise ValueError('invalid managed-network interface component: ' + key)
        return value

    pool = ipaddress.IPv4Network(values['APP_VETH_IPV4_CIDR'], strict=True)
    if not any(pool.subnet_of(block) for block in PRIVATE_V4) or not 16 <= pool.prefixlen <= 30:
        raise ValueError('invalid managed-network host pool')
    leases = number('APP_VETH_MAX_LEASES', 1, 128)
    if int(leases) * 4 > pool.num_addresses:
        raise ValueError('managed-network lease count exceeds host pool')
    app_dns = address('APP_VETH_DNS_ADDRESS')
    if ipaddress.IPv4Address(app_dns) in pool:
        raise ValueError('managed DNS endpoint overlaps host pool')
    strings = {
        'APP_VETH_IPV4_CIDR': str(pool),
        'APP_VETH_HOST_INTERFACE_PREFIX': interface('APP_VETH_HOST_INTERFACE_PREFIX'),
        'APP_VETH_HOST_INTERFACE_SUFFIX': interface('APP_VETH_HOST_INTERFACE_SUFFIX', True),
        'APP_VETH_PEER_INTERFACE_SUFFIX': interface('APP_VETH_PEER_INTERFACE_SUFFIX', True),
        'APP_VETH_NAMESPACE_INTERFACE': interface('APP_VETH_NAMESPACE_INTERFACE'),
        'APP_VETH_DNS_ADDRESS': app_dns,
        'APP_VETH_TLS_HOST_ADDRESS': address('APP_VETH_TLS_HOST_ADDRESS', listener=True),
        'APP_VETH_DNS_HOST_ADDRESS': address('APP_VETH_DNS_HOST_ADDRESS', listener=True),
        'SYSTEM_DNS_UPSTREAM_TLS_CA_FILE': values['SYSTEM_DNS_UPSTREAM_TLS_CA_FILE'],
        'MANAGED_NETWORK_PROXY_DRIVER': values['MANAGED_NETWORK_PROXY_DRIVER'],
    }
    integers = {
        'APP_VETH_MAX_LEASES': leases,
        'APP_VETH_TLS_HOST_PORT': number('APP_VETH_TLS_HOST_PORT', 1024, 65535),
        'APP_VETH_DNS_HOST_PORT': number('APP_VETH_DNS_HOST_PORT', 1024, 65535),
        'SYSTEM_DNS_CACHE_SIZE': number('SYSTEM_DNS_CACHE_SIZE', 1, 1000000),
        'SYSTEM_DNS_CACHE_MIN_TTL': number('SYSTEM_DNS_CACHE_MIN_TTL', 0, 3600),
        'LABWC_QBITTORRENT_ETHERNET_PORT': number('LABWC_QBITTORRENT_ETHERNET_PORT', 1024, 65535),
        'LABWC_QBITTORRENT_WIFI_PORT': number('LABWC_QBITTORRENT_WIFI_PORT', 1024, 65535),
    }
    block = '\n'.join('\n'.join((
        '            {',
        '                address = ' + json.dumps(str(ipaddress.ip_address(row['address_data']))) + ',',
        '                port = ' + str(row['tls_port']) + ',',
        '                tls_auth_name = ' + json.dumps(row['tls_auth_name']) + ',',
        '            },',
    )) for row in upstreams)
    # Construct token spellings from the fixed validated key set. Every field
    # must occur exactly once across the source graph. The native compiler
    # then validates the complete semantic graph, including all intersections.
    replacements = {
        '"' + '__INSTALLER_' + key + '__' + '"': json.dumps(value)
        for key, value in strings.items()
    }
    replacements.update({
        '__INSTALLER_' + key + '__': value for key, value in integers.items()
    })
    replacements['            ' + UPSTREAM_BLOCK_TOKEN.strip()] = block
    counts = dict.fromkeys(replacements, 0)
    result = {}
    for leaf in NETWORK_SOURCES:
        content = sources[leaf]
        if not content or len(content.encode('utf-8')) > 65536:
            raise ValueError('invalid fresh managed-network template size: ' + leaf)
        for token, value in replacements.items():
            counts[token] += content.count(token)
            content = content.replace(token, value)
        if '__INSTALLER_' in content or re.search(r'__[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*__', content):
            raise ValueError('unresolved managed-network placeholder: ' + leaf)
        result[leaf.removesuffix('.tmpl')] = content.encode('utf-8')
    if set(counts.values()) != {1}:
        raise ValueError('fresh managed-network template must consume each initializer exactly once')
    return result


PRIVATE_V4 = tuple(ipaddress.IPv4Network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def initialize_native_network(source: Path, raw_map: bytes, ca_input: str, *, mode: str) -> None:
    """Fresh target only. Stage and verify all eight files before publication.

    This is an installer operation, not a runtime migration/reload command.
    It cannot replace an existing configuration directory, even if empty.
    """
    import ctypes
    import subprocess

    if mode not in ('online', 'prefer-offline', 'offline'):
        raise ValueError('invalid installation mode')
    destination = DNS_POLICY_OUTPUT.parent
    directory(destination.parent)
    if os.path.lexists(destination):
        raise ValueError('managed-network initialization requires an absent destination')
    if {entry.name for entry in source.iterdir()} != set(NETWORK_SOURCES):
        raise ValueError('invalid managed-network source membership')
    templates = {leaf: read_owned(source / leaf, 65536).decode('utf-8')
                 for leaf in NETWORK_SOURCES}
    products = render_initial_network(templates, raw_map)
    values, upstreams = parse_policy(raw_map)
    ca_data = None
    if values['SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE'] == 'true':
        if ca_input == '-':
            raise ValueError('custom DNS CA input is required')
        # Authentication is data-only until the complete eight-file graph
        # has passed the native verifier. Never replace administrator trust.
        ca_data = custom_ca(read_owned(Path(ca_input), 256 * 1024))
    else:
        if ca_input != '-':
            raise ValueError('custom DNS CA input is forbidden in public CA mode')
        verify_public_for_installation(upstreams, mode)
    info = NETWORK_VERIFIER.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or info.st_mode & 0o022 or not info.st_mode & stat.S_IXUSR):
        raise ValueError('untrusted managed-network native verifier')
    # Both publications use no-replace rename on their own filesystem.
    # A previous installation or a concurrently created target is never
    # treated as this initialization's property.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int

    def rename_new(source: Path, target: Path) -> None:
        if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    def sync_directory(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    ca_path = Path(CUSTOM_CA)
    ca_stage = None
    ca_receipt = None
    graph_published = False
    stage = Path(tempfile.mkdtemp(prefix='.managed-network-initial-', dir=destination.parent))
    try:
        for leaf, data in products.items():
            publish(stage / leaf, data)
        subprocess.run([str(NETWORK_VERIFIER), '--verify-schema2-candidate', str(stage)],
                       check=True, timeout=30, stdin=subprocess.DEVNULL,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        stage.chmod(0o755)
        sync_directory(stage)
        if ca_data is not None:
            directory(ca_path.parent)
            fd, name = tempfile.mkstemp(prefix='.installer-network-ca-', dir=ca_path.parent)
            ca_stage = Path(name)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(ca_data)
                os.fchmod(stream.fileno(), 0o644)
                stream.flush()
                os.fsync(stream.fileno())
                info = os.fstat(stream.fileno())
                identity = (info.st_dev, info.st_ino)
            rename_new(ca_stage, ca_path)
            ca_receipt = identity
            ca_stage = None
            sync_directory(ca_path.parent)
        # The complete graph becomes visible only after its trust input.
        rename_new(stage, destination)
        graph_published = True
        sync_directory(destination.parent)
    finally:
        try:
            if ca_stage is not None:
                ca_stage.unlink()
            if ca_receipt is not None and not graph_published:
                # Roll back only the exact newly published, unchanged CA.
                # If an independent owner replaced it, preserve that file.
                try:
                    info = ca_path.lstat()
                except FileNotFoundError:
                    pass
                else:
                    if ((info.st_dev, info.st_ino) != ca_receipt
                            or read_owned(ca_path, 256 * 1024) != ca_data):
                        raise ValueError('fresh managed-network CA rollback identity changed')
                    current = ca_path.lstat()
                    if (current.st_dev, current.st_ino) != ca_receipt:
                        raise ValueError('fresh managed-network CA rollback identity changed')
                    ca_path.unlink()
                    sync_directory(ca_path.parent)
        finally:
            if not graph_published and stage.exists():
                for leaf in products:
                    try:
                        (stage / leaf).unlink()
                    except FileNotFoundError:
                        pass
                stage.rmdir()
    print('event=managed-network-initialization status=published schema=2', flush=True)


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != '--installation-mode' or argv[1] not in ('online', 'prefer-offline', 'offline'):
        raise ValueError('explicit valid installation mode is required')
    mode, argv = argv[1], argv[2:]
    if len(argv) == 4 and argv[0] == '--fresh-network':
        if os.geteuid() != 0:
            raise ValueError('fresh managed-network initialization is root only')
        initialize_native_network(Path(argv[1]), read_owned(Path(argv[2]), 128 * 1024), argv[3], mode=mode)
        return 0
    if os.geteuid() != 0 or len(argv) != 3:
        raise ValueError('usage (installer target chroot, root only): stubby-config.py --installation-mode MODE TEMPLATE MAP CUSTOM_CA_OR_DASH')
    template, mapping, ca_input = argv
    values, upstreams = parse_policy(read_owned(Path(mapping), 128 * 1024))
    content = render(read_owned(Path(template), 64 * 1024).decode('utf-8'), values, upstreams)
    if values['SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE'] == 'true':
        if ca_input == '-':
            raise ValueError('custom DNS CA input is required')
        certificate = custom_ca(read_owned(Path(ca_input), 256 * 1024))
        publish(Path(CUSTOM_CA), certificate)
    else:
        if ca_input != '-':
            raise ValueError('custom DNS CA input is forbidden in public CA mode')
        verify_public_for_installation(upstreams, mode)
    publish(OUTPUT, content)
    print('event=stubby-configuration status=published', flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError) as error:
        message = ''.join(character if character.isprintable() else ' ' for character in str(error))[:600]
        print('Stubby configuration: ' + message, file=sys.stderr)
        raise SystemExit(2)
