"""Data-only restricted Lua profile compiler for the native application plan.

No Lua VM, dynamic imports of legacy profiles, eval, function expressions,
executable hooks, file lookup or network access. The caller supplies rendered
bytes and owns the trusted source/publication boundary.
"""
from __future__ import annotations

import ast
import json
import re

MAX_BYTES = 256 * 1024
MAX_NODES = 16384
TOKEN = re.compile(r'\s+|--[^\r\n]*|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|"(?:[^"\\\x00-\x1f]|\\["\\])*"|[{},=]')
ID = re.compile(r'[a-z][a-z0-9-]{0,63}\Z')
FAMILIES = {
    'chromium': 'familyChromium', 'electron': 'familyElectron',
    'mozilla': 'familyMozilla', 'gtk': 'familyGtk', 'qt': 'familyQt',
    'sdl': 'familySdl', 'multimedia': 'familyMultimedia',
    'generic': 'familyGeneric',
}
BACKENDS = {
    'direct': 'backendDirect', 'persistent': 'backendPersistent',
    'ram': 'backendRam', 'dedicated-torrent': 'backendDedicatedTorrent',
}
NEEDS = {
    'workspace': 'needWorkspace', 'camera': 'needCamera', 'usb': 'needUsb',
    'usb_hotplug': 'needUsbHotplug', 'hidraw': 'needHidraw',
    'game_devices': 'needGameDevices',
    'devops': 'needDevops',
    'gpg': 'needPrimaryGpg',
}
BOOLEAN_FIELDS = {*NEEDS, 'pure_privacy', 'synthetic_identity', 'browser_proxy'}
# This member is authored exclusively in the native data catalog.
NATIVE_ONLY_IDS = frozenset({'help'})
FIELDS = BOOLEAN_FIELDS | {
    'id', 'family', 'scope', 'normal_backend', 'executable', 'candidates',
    'privacy_executable', 'privacy_candidates',
}


def parse_lua(raw: bytes):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError('invalid profile source size')
    source = raw.decode('ascii')
    tokens = []
    position = 0
    while position < len(source):
        match = TOKEN.match(source, position)
        if match is None:
            raise ValueError('unsupported declarative Lua token')
        token = match.group()
        position = match.end()
        if token.isspace() or token.startswith('--'):
            continue
        tokens.append(token)
        if len(tokens) > MAX_NODES * 5:
            raise ValueError('oversized declarative Lua token stream')
    index = nodes = 0

    def peek(offset=0):
        return tokens[index + offset] if index + offset < len(tokens) else None

    def take(expected=None):
        nonlocal index
        value = peek()
        if value is None or expected is not None and value != expected:
            raise ValueError('invalid declarative Lua syntax')
        index += 1
        return value

    def value(depth):
        nonlocal nodes
        nodes += 1
        if depth > 16 or nodes > MAX_NODES:
            raise ValueError('declarative Lua nesting or node limit exceeded')
        token = take()
        if token == '{':
            if peek() == '}':
                take('}')
                return []
            mapping = peek(1) == '='
            result = {} if mapping else []
            while True:
                if mapping:
                    key = take()
                    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key) or key in result:
                        raise ValueError('invalid or duplicate declarative Lua field')
                    take('=')
                    result[key] = value(depth + 1)
                else:
                    result.append(value(depth + 1))
                if peek() == '}':
                    take('}')
                    return result
                take(',')
                if peek() == '}':
                    take('}')
                    return result
        if token.startswith('"'):
            result = json.loads(token)
            if '\0' in result or len(result) > 4096:
                raise ValueError('invalid declarative Lua string')
            return result
        if token in ('true', 'false'):
            return token == 'true'
        if token.isdecimal() and len(token) <= 9 and (token == '0' or not token.startswith('0')):
            return int(token)
        raise ValueError('declarative Lua permits literals only')

    take('return')
    result = value(0)
    if peek() is not None:
        raise ValueError('trailing declarative Lua content')
    return result


def _path(value):
    if (type(value) is not str or not value.startswith('/') or len(value) > 4096
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in ('', '.', '..') for part in value.split('/')[1:])
            or ('__' + 'INSTALLER_') in value):
        raise ValueError('invalid rendered application executable')
    return value


def _candidate_paths(value):
    if type(value) is not list or len(value) > 16:
        raise ValueError('invalid executable candidates')
    paths = [_path(path) for path in value]
    if len(set(paths)) != len(paths):
        raise ValueError('duplicate executable candidates')
    return paths


def _dict_fields(node, *, spreads=False):
    if not isinstance(node, ast.Dict):
        raise ValueError('legacy profile is not a literal dictionary')
    result = {}
    for key, value in zip(node.keys, node.values):
        if key is None and spreads and isinstance(value, ast.Name) and value.id == 'NATIVE_VETH_SANDBOX_DEFAULTS':
            continue
        if not isinstance(key, ast.Constant) or type(key.value) is not str or key.value in result:
            raise ValueError('ambiguous legacy profile key')
        result[key.value] = value
    return result


def legacy_projection(reference: bytes):
    # Read only the selected legacy literal fields. Other profile values
    # may contain calls/f-strings and must never be evaluated or imported.
    if len(reference) > MAX_BYTES:
        raise ValueError('oversized legacy profile reference')
    wanted = {'APPS', 'WAYLAND_COMPAT_APPS', 'PERSISTENT_SANDBOX_CONFIG', 'BROWSER_PROXY_POLICIES'}
    found = {}
    for statement in ast.parse(reference).body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name) and target.id in wanted:
                    if target.id in found:
                        raise ValueError('duplicate legacy profile declaration')
                    found[target.id] = statement.value
    if set(found) != wanted:
        raise ValueError('missing legacy profile declaration')
    compat = ast.literal_eval(found['WAYLAND_COMPAT_APPS'])
    if type(compat) is not tuple or compat:
        raise ValueError('private XWayland eligibility drift')
    apps = _dict_fields(found['APPS'])
    if NATIVE_ONLY_IDS & set(apps):
        raise ValueError('native-only application cannot have a second profile owner')
    sandbox = _dict_fields(found['PERSISTENT_SANDBOX_CONFIG'])
    proxy = _dict_fields(found['BROWSER_PROXY_POLICIES'])
    if not set(sandbox) <= set(apps) or not set(proxy) <= set(sandbox) - set(compat):
        raise ValueError('legacy sandbox or CONNECT policy membership drift')
    for node in proxy.values():
        _path(ast.literal_eval(node))

    def scalar(fields, key, default):
        return ast.literal_eval(fields[key]) if key in fields else default

    result = {}
    for app, node in apps.items():
        fields = _dict_fields(node)
        sb = _dict_fields(sandbox[app], spreads=True) if app in sandbox else {}
        executable = scalar(fields, 'exec', None)
        candidates = list(scalar(fields, 'exec_candidates', ()))
        if app in compat:
            backend = 'compatibility'
        elif scalar(fields, 'ram_sandbox', False):
            backend = 'ram'
        elif scalar(fields, 'persistent_sandbox', False):
            backend = 'persistent'
        elif app == 'qbittorrent':
            backend = 'dedicated-torrent'
        else:
            backend = 'direct'
        # A family is behavior metadata, never a capability grant. Match
        # executable argument constructors rather than maintaining a second
        # exhaustive list of application names. Literal toolkits share one
        # adapter; their finer family label is descriptive.
        args = fields['args']
        adapter = 'literal'
        if app in compat:
            adapter = 'private-xwayland'
        elif isinstance(args, ast.Call) and isinstance(args.func, ast.Name):
            adapter = {'browser_args': 'chromium', 'electron_args': 'electron'}.get(args.func.id)
            if adapter is None or args.keywords or ast.literal_eval(ast.Tuple(elts=args.args, ctx=ast.Load())) != (app, 'launch'):
                raise ValueError('invalid managed argument adapter: ' + app)
        elif not isinstance(args, (ast.List, ast.Tuple)):
            raise ValueError('invalid literal argument adapter: ' + app)
        usb_hotplug = scalar(sb, 'usb_hotplug', False) or app == 'ledger-live'
        game_devices = scalar(sb, 'game_devices', False)
        result[app] = {
            'adapter': adapter,
            'browser_proxy': app in proxy,
            'id': app, 'scope': 'compatibility' if app in compat else 'managed',
            'normal_backend': backend, 'executable': executable,
            'candidates': candidates,
            'privacy_executable': scalar(fields, 'privacy_exec', executable),
            'privacy_candidates': list(scalar(fields, 'privacy_exec_candidates', candidates)),
            'pure_privacy': scalar(fields, 'pure_privacy', False),
            'workspace': scalar(fields, 'bind_workspace', False),
            'gpg': app in {'bitwarden', 'keepassxc', 'ledger-live'},
            'devops': scalar(fields, 'requires_devops_environment', False) or app == 'chatgpt',
            'synthetic_identity': scalar(sb, 'synthetic_identity', False),
            'camera': scalar(sb, 'camera_devices', False),
            'usb': scalar(sb, 'usb_devices', False),
            'usb_hotplug': usb_hotplug,
            'hidraw': usb_hotplug or game_devices,
            'game_devices': game_devices,
        }
    return result


def validate_native_only(row):
    """Admit the offline Help capability record on its own native contract."""
    if row['id'] not in NATIVE_ONLY_IDS:
        raise ValueError('unknown native-only application')
    required = {'family': 'gtk', 'scope': 'managed', 'normal_backend': 'direct',
                'candidates': [], 'privacy_candidates': [],
                'privacy_executable': row['executable']}
    if (any(row[key] != value for key, value in required.items())
            or not row['executable'].endswith('/labwc-help-gtk')
            or any(row[key] for key in BOOLEAN_FIELDS)):
        raise ValueError('invalid native-only Help capability')


def validate_profiles(raw: bytes, reference: bytes):
    root = parse_lua(raw)
    if type(root) is not dict or set(root) != {'schema', 'profiles'} or type(root['schema']) is not int or root['schema'] != 1:
        raise ValueError('invalid application catalog schema')
    if type(root['profiles']) is not list or not 1 <= len(root['profiles']) <= 128:
        raise ValueError('invalid application catalog count')
    legacy = legacy_projection(reference)
    result = {}
    for row in root['profiles']:
        if type(row) is not dict or set(row) != FIELDS:
            raise ValueError('unknown or missing application profile field')
        app = row['id']
        if type(app) is not str or not ID.fullmatch(app) or app in result:
            raise ValueError('invalid or duplicate application profile ID')
        if type(row['family']) is not str or row['family'] not in FAMILIES:
            raise ValueError('unknown application family')
        if app not in legacy and app not in NATIVE_ONLY_IDS:
            raise ValueError('unknown application profile')
        if app not in NATIVE_ONLY_IDS:
            adapter = legacy[app]['adapter']
            expected = row['family'] if row['family'] in ('chromium', 'electron') else 'literal'
            if adapter != expected:
                raise ValueError('mismatched application argument adapter')
        if type(row['normal_backend']) is not str or row['normal_backend'] not in BACKENDS:
            raise ValueError('unknown application backend')
        if row['scope'] != 'managed' or app in ('discord', 'zoom'):
            raise ValueError('retired application or entrypoint scope')
        if any(type(row[key]) is not bool for key in BOOLEAN_FIELDS):
            raise ValueError('invalid typed application capability')
        if row['usb_hotplug'] and not row['usb']:
            raise ValueError('USB hotplug requires explicit USB eligibility')
        if row['normal_backend'] == 'ram' and not row['pure_privacy']:
            raise ValueError('RAM backend lacks privacy eligibility')
        for field in ('executable', 'privacy_executable'):
            _path(row[field])
        for field in ('candidates', 'privacy_candidates'):
            _candidate_paths(row[field])
        if app in NATIVE_ONLY_IDS:
            validate_native_only(row)
        else:
            projected = {key: value for key, value in row.items() if key != 'family'}
            if {key: value for key, value in legacy[app].items() if key != 'adapter'} != projected:
                raise ValueError('application contract drift: ' + app)
        result[app] = row
    if set(result) != set(legacy) | NATIVE_ONLY_IDS:
        raise ValueError('application catalog membership drift')
    return [result[app] for app in sorted(result)]


def persistent_resource_projection(reference: bytes):
    """Compile literal persistent-state policy; never execute the reference.

    Every named persistent profile uses the same native directory owner.
    Bitwarden's messaging destinations are an explicit compiled subset.
    Only explicitly selected tuple declarations and tuple spreads are read;
    no profile expressions are evaluated.
    """
    if len(reference) > MAX_BYTES:
        raise ValueError('oversized resource policy reference')
    declarations = {}
    path_tuples = {'CHATGPT_PERSISTENT_PATHS', 'TUTA_PERSISTENT_PATHS',
                   'BITWARDEN_NATIVE_MESSAGING_PATHS',
                   'CHATGPT_DEVOPS_READ_ONLY_HOME_DIRECTORIES',
                   'CHATGPT_DEVOPS_READ_ONLY_HOME_FILES',
                   'CHATGPT_DEVOPS_READ_WRITE_HOME_DIRECTORIES',
                   'CHATGPT_DOWNLOAD_HOME_DIRECTORIES', 'TUTA_ATTACHMENT_READ_WRITE_PATHS',
                   'CHATGPT_DEVOPS_READ_WRITE_PATHS', 'CHATGPT_VIRTUALIZATION_READ_ONLY_SYSTEM_PATHS'}
    pair_tuples = {'TUTA_INTEGRATION_DIRECTORY_BINDS'}
    wanted = {'APPS', 'PERSISTENT_SANDBOX_CONFIG', 'NATIVE_VETH_SANDBOX_DEFAULTS'} | path_tuples | pair_tuples
    for statement in ast.parse(reference).body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name) and target.id in wanted:
                    if target.id in declarations:
                        raise ValueError('duplicate resource policy declaration')
                    declarations[target.id] = statement.value
    if set(declarations) != wanted:
        raise ValueError('missing resource policy declaration')
    defaults = _dict_fields(declarations['NATIVE_VETH_SANDBOX_DEFAULTS'])
    sandboxes = _dict_fields(declarations['PERSISTENT_SANDBOX_CONFIG'])
    apps = _dict_fields(declarations['APPS'])
    # Resolve only the declared literal tuples. Reject calls, alias chains,
    # arbitrary names and nested spreads instead of evaluating Python.
    tuple_values = {}
    for name in sorted(path_tuples):
        value = ast.literal_eval(declarations[name])
        if type(value) is not tuple or len(value) > 128:
            raise ValueError('invalid persistent path tuple: ' + name)
        tuple_values[name] = value

    def resource_paths(node):
        if isinstance(node, ast.Name) and node.id in tuple_values:
            return tuple_values[node.id]
        if not isinstance(node, ast.Tuple):
            raise ValueError('invalid persistent path expression')
        result = []
        for element in node.elts:
            if isinstance(element, ast.Starred):
                if not isinstance(element.value, ast.Name) or element.value.id not in tuple_values:
                    raise ValueError('invalid persistent path spread')
                result.extend(tuple_values[element.value.id])
            else:
                result.append(ast.literal_eval(element))
            if len(result) > 128:
                raise ValueError('too many persistent paths')
        return tuple(result)

    def safe_relative(path):
        return (type(path) is str and 0 < len(path) < 4096
                and all(part not in ('', '.', '..') for part in path.split('/'))
                and all(32 <= ord(ch) <= 126 for ch in path))

    def safe_absolute(path):
        return (type(path) is str and path.startswith('/') and safe_relative(path[1:])
                and path.split('/')[1] not in ('proc', 'dev', 'run', 'tmp'))

    def resource_pairs(node, valid_path=safe_relative):
        if node is None:
            return ()
        if isinstance(node, ast.Name) and node.id in pair_tuples:
            node = declarations[node.id]
        pairs = ast.literal_eval(node)
        if (type(pairs) is not tuple or len(pairs) > 128
                or any(type(pair) is not tuple or len(pair) != 2
                       or not all(valid_path(path) for path in pair)
                       for pair in pairs)):
            raise ValueError('invalid native directory-bind policy')
        if len({destination for _, destination in pairs}) != len(pairs):
            raise ValueError('duplicate native directory-bind destination')
        return pairs

    special = {'qbittorrent'}
    for app, node in apps.items():
        fields = _dict_fields(node)
        if 'database_state_directory' in fields and (app in special or app not in sandboxes
                or not ast.literal_eval(fields.get('persistent_sandbox', ast.Constant(False)))):
            raise ValueError('database state requires the native persistent owner: ' + app)
    result = {}
    for app, node in sandboxes.items():
        fields = _dict_fields(apps[app])
        if app in special or not ast.literal_eval(fields.get('persistent_sandbox', ast.Constant(False))):
            continue
        config = _dict_fields(node, spreads=True)
        if any(key is None for key in node.keys):
            if node.keys.count(None) != 1 or node.keys[0] is not None:
                raise ValueError('ambiguous resource default precedence: ' + app)
            config = {**defaults, **config}

        def scalar(key, default):
            return ast.literal_eval(config[key]) if key in config else default

        paths = resource_paths(config.get('persistent_paths'))
        if type(paths) is not tuple or len(paths) > 128:
            raise ValueError('invalid native persistent paths: ' + app)
        for path in paths:
            if (type(path) is not str or len(path) not in range(1, 4096)
                    or any(part in ('', '.', '..') for part in path.split('/'))
                    or any(ord(ch) < 32 or ord(ch) > 126 for ch in path)):
                raise ValueError('invalid native persistent relative path: ' + app)
        if len(set(paths)) != len(paths):
            raise ValueError('duplicate native persistent path: ' + app)
        preserve = scalar('preserve_persistent_modes', False)
        # ChatGPT's existing account directories must retain their modes.
        if app == 'chatgpt':
            preserve = True
        by_application = scalar('shared_temp_directory_by_application', False)
        shared = scalar('shared_temp_directory', None)
        if type(preserve) is not bool or type(by_application) is not bool:
            raise ValueError('invalid native directory policy: ' + app)
        if shared is None:
            shared = 'labwc-' + app + '-tmp' if by_application else ''
        if type(shared) is not str or (shared and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', shared)):
            raise ValueError('invalid native shared runtime directory: ' + app)
        if app in {'chromium', 'vivaldi'} and not {'.pki/nssdb', '.local/share/pki/nssdb'} <= set(paths):
            raise ValueError('missing browser NSS compatibility paths: ' + app)
        messaging = tuple_values['BITWARDEN_NATIVE_MESSAGING_PATHS'] if app == 'bitwarden' else ()
        if app == 'bitwarden' and (not messaging or len(set(messaging)) != len(messaging)
                                  or not set(messaging) <= set(paths)):
            raise ValueError('invalid Bitwarden messaging directory subset')
        integration = resource_pairs(config.get('integration_directory_binds'))
        persistent_binds = resource_pairs(config.get('persistent_directory_binds'))
        destinations = [destination for _, destination in (*integration, *persistent_binds)]
        if len(set(destinations)) != len(destinations):
            raise ValueError('duplicate native directory-bind destination: ' + app)
        # The existing ordered HOME policy is the authority for these exact
        # paths. A missing optional resource never becomes a new directory.
        home_mounts = []
        seen_home = set()
        for key, kind in (
            ('ro_bind_home_paths', 'homeRequiredRoFile'),
            ('rw_bind_home_paths', 'homeRequiredRwFile'),
            ('ro_bind_home_optional_files', 'homeOptionalRoFile'),
            ('ro_bind_home_directories', 'homeOptionalRoDirectory'),
            ('rw_bind_home_directories', 'homeOptionalRwDirectory'),
        ):
            for path in resource_paths(config[key]) if key in config else ():
                if not safe_relative(path) or path in seen_home:
                    raise ValueError('invalid or duplicate HOME mount: ' + app)
                seen_home.add(path)
                home_mounts.append((path, kind))
        runtime_mounts = []
        seen_runtime = set()
        for key, required_key, directory in (
            ('runtime_directories', 'required_runtime_directories', True),
            ('runtime_sockets', 'required_runtime_sockets', False),
        ):
            entries = resource_paths(config.get(key))
            required = resource_paths(config[required_key]) if required_key in config else ()
            if (not all(safe_relative(path) for path in (*entries, *required))
                    or len(set(required)) != len(required) or not set(required) <= set(entries)):
                raise ValueError('invalid required runtime resource subset: ' + app)
            for path in entries:
                if (not safe_relative(path) or path in seen_runtime
                        or path.split('/')[0] in ('bus', 'labwc-session-closing', shared)):
                    raise ValueError('invalid or duplicate runtime mount: ' + app)
                seen_runtime.add(path)
                runtime_mounts.append((path, directory, path in required))
        user_media = scalar('user_media_directory', False)
        if type(user_media) is not bool:
            raise ValueError('invalid user media directory policy: ' + app)
        absolute_mounts = []
        absolute_destinations = set()
        for key, kind in (
            ('ro_bind_paths', 'absoluteOptionalRo'),
            ('ro_bind_directory_paths', 'absoluteRoDirectory'),
            ('rw_bind_paths', 'absoluteRwDirectory'),
        ):
            for path in resource_paths(config[key]) if key in config else ():
                if not safe_absolute(path) or path in absolute_destinations:
                    raise ValueError('invalid or duplicate absolute mount: ' + app)
                absolute_destinations.add(path)
                absolute_mounts.append((path, path, kind))
        for source, destination in resource_pairs(config.get('rw_bind_directory_pairs'), safe_absolute):
            if source == destination or destination in absolute_destinations:
                raise ValueError('invalid absolute directory pair: ' + app)
            absolute_destinations.add(destination)
            absolute_mounts.append((source, destination, 'absoluteRwPair'))
        database = scalar('database_state', False)
        directory = ast.literal_eval(fields.get('database_state_directory', ast.Constant('')))
        if (type(database) is not bool or type(directory) is not str
                or bool(directory) != database
                or (directory and not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', directory))):
            raise ValueError('invalid managed database directory policy: ' + app)
        result[app] = (paths, preserve, shared, messaging, integration, persistent_binds,
                       tuple(home_mounts), tuple(runtime_mounts), user_media,
                       tuple(absolute_mounts), directory)
    return result


def specialized_runtime_projection(reference: bytes):
    """Compile literal private state only; no Python runtime preparation."""
    if len(reference) > MAX_BYTES:
        raise ValueError('oversized runtime state policy')
    declarations = [statement.value for statement in ast.parse(reference).body
                    if isinstance(statement, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'NATIVE_RUNTIME_STATE'
                            for target in statement.targets)]
    if len(declarations) != 1:
        raise ValueError('missing or duplicate native runtime state declaration')
    def relative(path):
        return (type(path) is str and 0 < len(path) < 4096
                and all(part not in ('', '.', '..') for part in path.split('/'))
                and all(32 <= ord(ch) <= 126 for ch in path))
    def seed_path(path):
        return (type(path) is str and path.startswith('/') and relative(path[1:])
                and path.split('/')[1] not in ('proc', 'dev', 'run', 'tmp')
                and ('__' + 'INSTALLER_') not in path)
    result = {}
    for app, node in _dict_fields(declarations[0]).items():
        fields = _dict_fields(node)
        if set(fields) != {'directories', 'files'} or not ID.fullmatch(app):
            raise ValueError('invalid native runtime state entry')
        directories = ast.literal_eval(fields['directories'])
        files = ast.literal_eval(fields['files'])
        if (type(directories) is not tuple or len(directories) > 128
                or type(files) is not tuple or len(files) > 128):
            raise ValueError('invalid native runtime state tuple')
        paths = []
        for record in directories:
            if (type(record) is not tuple or len(record) != 2 or not relative(record[0])
                    or type(record[1]) is not int or record[1] != 0o700
                    or record[0] in paths):
                raise ValueError('invalid native private directory')
            paths.append(record[0])
        seeds = []
        destinations = set()
        for record in files:
            if (type(record) is not tuple or len(record) != 3 or not relative(record[0])
                    or record[0].rpartition('/')[0] not in paths or record[0] in paths
                    or record[0] in destinations
                    or type(record[1]) is not int or record[1] != 0o600
                    or (record[2] is not None and not seed_path(record[2]))):
                raise ValueError('invalid native private state file')
            destinations.add(record[0])
            seeds.append((record[0], record[2] or ''))
        result[app] = (tuple(paths), tuple(seeds))
    return result


def initial_environment_projection(reference: bytes):
    """Compile the authored initial environment without loading a profile."""
    if len(reference) > MAX_BYTES:
        raise ValueError('oversized application environment reference')
    declarations = [statement.value for statement in ast.parse(reference).body
                    if isinstance(statement, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'APPS'
                            for target in statement.targets)]
    if len(declarations) != 1:
        raise ValueError('missing or duplicate application environment declaration')
    # Identity, loader and lifecycle authority are not generic app settings.
    # Agenda's existing GTK interposer is the sole initial loader exception.
    allowed = frozenset({
        'GDK_BACKEND', 'TZ', 'GDK_WAYLAND_DISABLE', 'GTK_CSD',
        'GSETTINGS_SCHEMA_DIR', 'MOZ_ENABLE_WAYLAND', 'MOZ_CRASHREPORTER_DISABLE',
        'VIVALDI_FFMPEG_AUTO', 'ELECTRON_OZONE_PLATFORM_HINT', 'GTK_USE_PORTAL',
        'POSTMAN_CLI_SYSTEM_INSTALL', 'POSTMAN_CLI_NO_MODIFY_PATH', 'QT_QPA_PLATFORM',
        'QT_WAYLAND_DISABLE_WINDOWDECORATION', 'APPDIR', 'SDL_VIDEODRIVER',
        'FREERDP_ASKPASS', 'QT_STYLE_OVERRIDE',
    })
    result = {}
    for app, node in _dict_fields(declarations[0]).items():
        fields = _dict_fields(node)
        values = _dict_fields(fields['env'])
        if len(values) > 64:
            raise ValueError('oversized application initial environment')
        admitted = []
        for name, value in values.items():
            value = ast.literal_eval(value)
            if (type(value) is not str or len(value) > 4096
                    or any(not 32 <= ord(ch) < 127 for ch in value)
                    or ('__' + 'INSTALLER_') in value):
                raise ValueError('invalid application initial environment value')
            if name == 'LD_PRELOAD' and app == 'agenda':
                _path(value)
                if not value.endswith('/libgtk-nocsd.so.0'):
                    raise ValueError('invalid Agenda interposer identity')
            elif name not in allowed:
                raise ValueError('unapproved application initial environment field: ' + name)
            if name in {'APPDIR', 'GSETTINGS_SCHEMA_DIR', 'FREERDP_ASKPASS'}:
                _path(value)
            admitted.append((name, value))
        result[app] = tuple(sorted(admitted))
    return result


def late_environment_projection(runtime: bytes, reference: bytes, *, private=False):
    """Compile the final static graphics/application overlay from literal data.

    Preserve the historical precedence, including the narrower compatibility
    renderer and explicit Cairo selection. No imported Python policy, arbitrary
    attribute access, call execution or ambient environment lookup.
    """
    def declarations(raw):
        if not 0 < len(raw) <= MAX_BYTES:
            raise ValueError('invalid application environment reference size')
        result = {}
        for statement in ast.parse(raw).body:
            if isinstance(statement, ast.Assign):
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        if target.id in result:
                            raise ValueError('duplicate environment declaration')
                        result[target.id] = statement.value
        return result

    shared = declarations(runtime)
    profiles = declarations(reference)

    def text(value):
        if (type(value) is not str or len(value) > 4096
                or any(not 32 <= ord(ch) < 127 for ch in value)
                or ('__' + 'INSTALLER_') in value):
            raise ValueError('invalid rendered environment literal')
        return value

    def sequence(node, names):
        if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) > 64:
            raise ValueError('invalid environment sequence')
        values = []
        for element in node.elts:
            if isinstance(element, ast.Starred):
                if not isinstance(element.value, ast.Name) or element.value.id not in names:
                    raise ValueError('unknown environment sequence spread')
                values.extend(names[element.value.id])
            elif isinstance(element, ast.Name) and element.id in names:
                values.append(names[element.id])
            else:
                values.append(ast.literal_eval(element))
        return [text(value) for value in values]

    angle = sequence(shared['ANGLE_GL_ARGS'], {})
    tables = {}

    def table(node, allowed, spreads=False):
        if not isinstance(node, ast.Dict) or len(node.keys) > 64:
            raise ValueError('invalid environment dictionary')
        result = {}
        explicit = set()
        for key, value in zip(node.keys, node.values):
            if key is None:
                if not spreads or not isinstance(value, ast.Name) or value.id not in tables:
                    raise ValueError('unapproved environment dictionary spread')
                result.update(tables[value.id])
                continue
            key = ast.literal_eval(key)
            if type(key) is not str or key not in allowed or key in explicit:
                raise ValueError('unapproved or duplicate environment field')
            explicit.add(key)
            # Only the existing literal QtWebEngine flag concatenation is
            # admitted. Interpret its closed syntax as data, never call it.
            if isinstance(value, ast.Call):
                if (not spreads or key != 'QTWEBENGINE_CHROMIUM_FLAGS'
                        or not isinstance(value.func, ast.Attribute)
                        or not isinstance(value.func.value, ast.Constant)
                        or value.func.value.value != ' ' or value.func.attr != 'join'
                        or len(value.args) != 1 or value.keywords):
                    raise ValueError('nonliteral environment expression')
                value = ' '.join(sequence(value.args[0], {'ANGLE_GL_ARGS': angle}))
            else:
                value = ast.literal_eval(value)
            result[key] = text(value)
        if not set(result) <= allowed:
            raise ValueError('environment spread exceeds field scope')
        return result

    graphics = frozenset({
        'ANGLE_DEFAULT_PLATFORM', 'GSK_RENDERER', 'GDK_DISABLE', 'QT_OPENGL',
        'QTWEBENGINE_CHROMIUM_FLAGS', 'QSG_RHI_BACKEND', 'SDL_RENDER_DRIVER',
        'WGPU_BACKEND', 'GDK_BACKEND', 'MOZ_ENABLE_WAYLAND', 'QT_QPA_PLATFORM',
    })
    acceleration = frozenset({
        'LIBVA_DRIVER_NAME', 'GBM_BACKEND', 'NVD_BACKEND',
        '__GLX_VENDOR_LIBRARY_NAME', '__NV_PRIME_RENDER_OFFLOAD',
    })
    for name in ('MANAGED_NO_VULKAN_ENVIRONMENT', 'MANAGED_WAYLAND_OPENGL_ENVIRONMENT',
                 'MANAGED_NATIVE_OPENGL_ENVIRONMENT'):
        tables[name] = table(shared[name], graphics, spreads=True)
    if private:
        return tables['MANAGED_NATIVE_OPENGL_ENVIRONMENT']
    intel = table(shared['INTEL_ACCELERATION_ENV'], acceleration)
    nvidia = table(shared['NVIDIA_ACCELERATION_ENV'], acceleration)
    # Profile mode overlays are narrower than the common GPU contract.
    mode_fields = graphics | acceleration | {
        'MOZ_WEBRENDER', 'ELECTRON_OZONE_PLATFORM_HINT', 'GTK_USE_PORTAL',
        'QT_WAYLAND_DISABLE_WINDOWDECORATION', 'APPDIR', 'TZ', 'SDL_VIDEODRIVER',
    }
    result = {}
    for app, node in _dict_fields(profiles['APPS']).items():
        fields = _dict_fields(node)
        renderer = ast.literal_eval(fields.get('gsk_renderer', ast.Constant('opengl')))
        if renderer not in ('opengl', 'cairo'):
            raise ValueError('invalid managed GTK renderer')
        dirs = sequence(fields.get('library_dirs', ast.Tuple(elts=[], ctx=ast.Load())),
                        {})
        if any(':' in _path(directory) for directory in dirs):
            raise ValueError('invalid library directory separator')
        final = table(fields.get('final_env', ast.Dict(keys=[], values=[])), mode_fields)
        for mode, canonical in (('launch', {}), ('intel', intel), ('nvidia', nvidia)):
            values = dict(tables['MANAGED_WAYLAND_OPENGL_ENVIRONMENT'])
            if dirs:
                values['LD_LIBRARY_PATH'] = ':'.join(dirs)
            if mode != 'launch':
                values.update(table(fields.get(mode + '_env', ast.Dict(keys=[], values=[])),
                                    mode_fields))
                values.update(canonical)
            values.update(final)
            values.update(tables['MANAGED_NO_VULKAN_ENVIRONMENT'])
            values.update(tables['MANAGED_NATIVE_OPENGL_ENVIRONMENT'])
            values['GSK_RENDERER'] = renderer
            if renderer == 'cairo':
                values['GDK_DISABLE'] = 'vulkan,gl,egl'
            result.setdefault(app, {})[mode] = tuple(sorted(values.items()))
    return result


def emit_session_environment(runtime: bytes, reference: bytes):
    lines = ['## Generated fixed application environment overlays.',
             'import native_app_capabilities',
             'proc fixedLateEnvironment*(app, mode: string): seq[EnvironmentField] =',
             '  case app']
    for app, modes in sorted(late_environment_projection(runtime, reference).items()):
        if not ID.fullmatch(app):
            raise ValueError('invalid environment application identity')
        lines += ['  of ' + json.dumps(app) + ':', '    case mode']
        for mode, values in sorted(modes.items()):
            lines += ['    of ' + json.dumps(mode) + ':', '      @[' + ', '.join(
                '(name: ' + json.dumps(name) + ', value: ' + json.dumps(value) + ')'
                for name, value in values) + ']']
        lines.append('    else: raise newException(ValueError, "unknown application environment mode")')
    lines.append('  else: raise newException(ValueError, "unknown application environment identity")')
    private_environment = late_environment_projection(runtime, reference, private=True)
    lines += ['proc fixedPrivateEnvironment*(): seq[EnvironmentField] =',
              '  @[' + ', '.join('(name: ' + json.dumps(name) + ', value: ' + json.dumps(value) + ')'
                                 for name, value in sorted(private_environment.items())) + ']']
    return '\n'.join(lines) + '\n'


def required_runtime_projection(reference: bytes):
    """Independent literal oracle for the original runtime-file declarations."""
    if len(reference) > MAX_BYTES:
        raise ValueError('oversized runtime file reference')
    declarations = [statement.value for statement in ast.parse(reference).body
                    if isinstance(statement, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'APPS'
                            for target in statement.targets)]
    if len(declarations) != 1:
        raise ValueError('missing or duplicate application declaration')
    result = {}
    for app, node in _dict_fields(declarations[0]).items():
        fields = _dict_fields(node)
        values = ast.literal_eval(fields['required_runtime_files']) if 'required_runtime_files' in fields else ()
        if type(values) not in (tuple, list):
            raise ValueError('invalid legacy runtime file sequence')
        result[app] = tuple(_path(path) for path in values)
        if (len(result[app]) > 16 or len(set(result[app])) != len(result[app])
                or any(path.split('/')[1] not in ('usr', 'opt') for path in result[app])):
            raise ValueError('invalid legacy required runtime file scope')
    return result


def emit_registry(raw: bytes, reference: bytes):
    """Compile deterministic Nim literals; no profile source at runtime."""
    lines = ['## Generated data-only application registry.',
             'import native_app_capabilities', 'const applicationProfiles* = [']
    resources = persistent_resource_projection(reference)
    environment = initial_environment_projection(reference)
    runtime_state = specialized_runtime_projection(reference)
    required = required_runtime_projection(reference)
    if not set(runtime_state) <= set(resources):
        raise ValueError('native runtime state requires a persistent supervisor')
    for row in validate_profiles(raw, reference):
        (paths, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts, database) = resources.get(
            row['id'], ((), False, '', (), (), (), (), (), False, (), ''))
        state_directories, state_files = runtime_state.get(row['id'], ((), ()))
        def bind_pairs(pairs):
            return '@[' + ', '.join('(source: ' + json.dumps(source) + ', destination: ' +
                                     json.dumps(destination) + ')' for source, destination in pairs) + ']'
        literal = lambda key: json.dumps(row[key], ensure_ascii=True)
        seq = lambda key: '@[' + ', '.join(json.dumps(value) for value in row[key]) + ']'
        boolean = lambda key: 'true' if row[key] else 'false'
        needs = ', '.join(value for key, value in NEEDS.items() if row[key])
        scope = 'scopeManaged'
        lines.extend([
            '  AppProfile(id: ' + literal('id') + ', family: ' + FAMILIES[row['family']] + ',',
            '    scope: ' + scope + ', normalBackend: ' + BACKENDS[row['normal_backend']] + ',',
            '    executable: ' + literal('executable') + ', privacyExecutable: ' + literal('privacy_executable') + ',',
            '    candidates: ' + seq('candidates') + ', privacyCandidates: ' + seq('privacy_candidates') + ',',
            '    requiredRuntimeFiles: @[' + ', '.join(
                json.dumps(path) for path in required.get(row['id'], ())) + '],',
            '    purePrivacy: ' + boolean('pure_privacy') + ',',
            '    browserProxy: ' + boolean('browser_proxy') + ',',
            '    syntheticIdentity: ' + boolean('synthetic_identity') + ',',
            '    initialEnvironment: @[' + ', '.join('(name: ' + json.dumps(name) + ', value: ' +
                json.dumps(value) + ')' for name, value in environment.get(row['id'], ())) + '],',
            '    nativePersistentState: ' + ('true' if row['id'] in resources else 'false') + ',',
            '    preservePersistentModes: ' + ('true' if preserve else 'false') + ',',
            '    persistentPaths: @[' + ', '.join(json.dumps(path) for path in paths) + '],',
            '    messagingPaths: @[' + ', '.join(json.dumps(path) for path in messaging) + '],',
            '    runtimeStateDirectories: @[' + ', '.join(json.dumps(path) for path in state_directories) + '],',
            '    runtimeStateFiles: @[' + ', '.join('(path: ' + json.dumps(path) + ', seed: ' +
                json.dumps(seed) + ')' for path, seed in state_files) + '],',
            '    integrationBinds: ' + bind_pairs(integration) + ',',
            '    persistentBinds: ' + bind_pairs(persistent_binds) + ',',
            '    homeMounts: @[' + ', '.join('(path: ' + json.dumps(path) + ', kind: ' + kind + ')'
                                            for path, kind in home_mounts) + '],',
            '    runtimeMounts: @[' + ', '.join(
                '(path: ' + json.dumps(path) + ', directory: ' + str(directory).lower()
                + ', required: ' + str(required).lower() + ')'
                for path, directory, required in runtime_mounts) + '],',
            '    userMediaDirectory: ' + str(user_media).lower() + ',',
            '    absoluteMounts: @[' + ', '.join(
                '(source: ' + json.dumps(source) + ', destination: ' + json.dumps(destination)
                + ', kind: ' + kind + ')' for source, destination, kind in absolute_mounts) + '],',
            '    databaseDirectory: ' + json.dumps(database) + ',',
            '    sharedTemp: ' + json.dumps(shared) + ',',
            '    needs: {' + needs + '}),',
        ])
    lines.append(']')
    return '\n'.join(lines) + '\n'
