"""Compile the native-owned managed application catalogs as bounded data.

The installer supplies two authenticated, rendered sources. No interpreted
application module, executable policy expression or ambient lookup is needed.
The output is deterministic Nim data; this module is build-time only.
"""
from __future__ import annotations

import json
import re

MAX_BYTES = 256 * 1024
MAX_NODES = 16384
TOKEN = re.compile(r'\s+|--[^\r\n]*|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|"(?:[^"\\\x00-\x1f]|\\["\\])*"|[{},=]')
ID = re.compile(r'[a-z][a-z0-9-]{0,63}\Z')
MEMBER_ID = re.compile(r'[a-z][a-z0-9_]{0,63}\Z')
FAMILIES = {
    'chromium': 'familyChromium', 'electron': 'familyElectron',
    'mozilla': 'familyMozilla', 'gtk': 'familyGtk', 'qt': 'familyQt',
    'sdl': 'familySdl', 'multimedia': 'familyMultimedia',
    'generic': 'familyGeneric', 'wpe': 'familyWpe',
}
BACKENDS = {
    'direct': 'backendDirect', 'persistent': 'backendPersistent',
    'ram': 'backendRam', 'dedicated-torrent': 'backendDedicatedTorrent',
}
NEEDS = {
    'workspace': 'needWorkspace', 'camera': 'needCamera', 'usb': 'needUsb',
    'usb_hotplug': 'needUsbHotplug', 'hidraw': 'needHidraw',
    'game_devices': 'needGameDevices', 'devops': 'needDevops',
    'gpg': 'needPrimaryGpg',
}
BOOLEAN_FIELDS = {*NEEDS, 'pure_privacy', 'synthetic_identity', 'browser_proxy'}
# The offline Help owner has its own closed capability contract.
NATIVE_ONLY_IDS = frozenset({'help'})
# Narrow GPG launch gating to explicit password-vault and hardware-wallet apps.
REQUIRED_PRIMARY_GPG_IDS = frozenset({'bitwarden', 'keepassxc', 'ledger-live'})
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


def validate_profiles(raw: bytes):
    root = parse_lua(raw)
    if type(root) is not dict or set(root) != {'schema', 'profiles'} or type(root['schema']) is not int or root['schema'] != 1:
        raise ValueError('invalid application catalog schema')
    if type(root['profiles']) is not list or not 1 <= len(root['profiles']) <= 128:
        raise ValueError('invalid application catalog count')
    result = {}
    for row in root['profiles']:
        if type(row) is not dict or set(row) != FIELDS:
            raise ValueError('unknown or missing application profile field')
        app = row['id']
        if type(app) is not str or not ID.fullmatch(app) or app in result:
            raise ValueError('invalid or duplicate application profile ID')
        if type(row['family']) is not str or row['family'] not in FAMILIES:
            raise ValueError('unknown application family')
        if type(row['normal_backend']) is not str or row['normal_backend'] not in BACKENDS:
            raise ValueError('unknown application backend')
        # Display compatibility is no longer an application identity or
        # alternate storage/network backend. The old scope is retired.
        if row['scope'] != 'managed':
            raise ValueError('unknown application entrypoint scope')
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
            if app in REQUIRED_PRIMARY_GPG_IDS and not row['gpg']:
                raise ValueError('managed application lacks required account credential admission')
            if (row['normal_backend'] == 'dedicated-torrent') != (app == 'qbittorrent'):
                raise ValueError('invalid dedicated torrent owner')
            if row['browser_proxy'] and (row['normal_backend'] != 'persistent'
                    or row['family'] not in ('chromium', 'mozilla')):
                raise ValueError('CONNECT capability requires a persistent browser owner')
        result[app] = row
    if not NATIVE_ONLY_IDS <= set(result):
        raise ValueError('missing native Help capability')
    return [result[app] for app in sorted(result)]



INITIAL_FIELDS = frozenset({
    'GDK_BACKEND', 'TZ', 'GDK_WAYLAND_DISABLE', 'GTK_CSD',
    'GSETTINGS_SCHEMA_DIR', 'MOZ_ENABLE_WAYLAND', 'MOZ_CRASHREPORTER_DISABLE',
    'VIVALDI_FFMPEG_AUTO', 'ELECTRON_OZONE_PLATFORM_HINT', 'GTK_USE_PORTAL',
    'POSTMAN_CLI_SYSTEM_INSTALL', 'POSTMAN_CLI_NO_MODIFY_PATH', 'QT_QPA_PLATFORM',
    'QT_WAYLAND_DISABLE_WINDOWDECORATION', 'APPDIR', 'SDL_VIDEODRIVER',
    'FREERDP_ASKPASS', 'QT_STYLE_OVERRIDE',
})
GRAPHICS_FIELDS = frozenset({
    'ANGLE_DEFAULT_PLATFORM', 'GSK_RENDERER', 'GDK_DISABLE', 'QT_OPENGL',
    'QTWEBENGINE_CHROMIUM_FLAGS', 'QSG_RHI_BACKEND', 'SDL_RENDER_DRIVER',
    'WGPU_BACKEND', 'GDK_BACKEND', 'MOZ_ENABLE_WAYLAND', 'QT_QPA_PLATFORM',
})
ACCELERATION_FIELDS = frozenset({
    'LIBVA_DRIVER_NAME', 'GBM_BACKEND', 'NVD_BACKEND',
    '__GLX_VENDOR_LIBRARY_NAME', '__NV_PRIME_RENDER_OFFLOAD',
})
MODE_FIELDS = GRAPHICS_FIELDS | ACCELERATION_FIELDS | {
    'MOZ_WEBRENDER', 'ELECTRON_OZONE_PLATFORM_HINT', 'GTK_USE_PORTAL',
    'QT_WAYLAND_DISABLE_WINDOWDECORATION', 'APPDIR', 'TZ', 'SDL_VIDEODRIVER',
}
HOME_KINDS = frozenset({
    'homeRequiredRoFile', 'homeRequiredRwFile', 'homeOptionalRoFile',
    'homeOptionalRoDirectory', 'homeOptionalRwDirectory',
})
ABSOLUTE_KINDS = frozenset({
    'absoluteOptionalRo', 'absoluteRoDirectory', 'absoluteRwDirectory',
    'absoluteRwPair',
})
MODES = ('launch', 'intel', 'nvidia', 'pure-privacy')
APPLICATION_FIELDS = frozenset({
    'initial_environment', 'graphics', 'resources', 'state', 'sandbox', 'literal_arguments',
    'required_runtime_files',
})
RESOURCE_FIELDS = frozenset({
    'paths', 'preserve_modes', 'shared_temp', 'messaging_paths', 'integration_binds',
    'persistent_binds', 'home_mounts', 'runtime_mounts', 'user_media', 'absolute_mounts',
    'absolute_member_ids', 'integration_members', 'database_directory',
})


def fields(value, expected, label):
    if type(value) is not dict or set(value) != set(expected):
        raise ValueError('unknown or missing ' + label + ' field')
    return value


def bounded_rows(value, width=None):
    if type(value) is not list or len(value) > 128:
        raise ValueError('invalid native policy sequence')
    if width is not None and any(type(row) is not list or len(row) != width for row in value):
        raise ValueError('invalid native policy tuple')
    return value


def boolean(value):
    if type(value) is not bool:
        raise ValueError('invalid native policy boolean')
    return value


def text(value, *, empty=True):
    if (type(value) is not str or len(value) > 4096 or (not empty and not value)
            or any(not 32 <= ord(ch) < 127 for ch in value)
            or ('__' + 'INSTALLER_') in value):
        raise ValueError('invalid rendered native policy string')
    return value


def relative_path(value):
    text(value, empty=False)
    if value.startswith('/') or any(part in ('', '.', '..') for part in value.split('/')):
        raise ValueError('invalid relative native resource path')
    return value


def absolute_path(value):
    _path(value)
    text(value, empty=False)
    if value.split('/')[1] in ('proc', 'dev', 'run', 'tmp'):
        raise ValueError('invalid native absolute resource root')
    return value


def unique(values, label):
    if len(set(values)) != len(values):
        raise ValueError('duplicate native ' + label)
    return values


def paths(values, validator=relative_path):
    return tuple(unique([validator(value) for value in bounded_rows(values)], 'resource path'))


def pairs(values, validator=relative_path):
    result = tuple((validator(source), validator(destination))
                   for source, destination in bounded_rows(values, 2))
    unique([destination for _, destination in result], 'resource bind destination')
    return result


def argument_sequence(values):
    return [text(value, empty=False) for value in bounded_rows(values)]


def environment_table(value, allowed, *, agenda=False):
    if type(value) is not dict or len(value) > 64:
        raise ValueError('invalid native environment dictionary')
    result = {}
    for key, val in value.items():
        text(val)
        if agenda and key == 'LD_PRELOAD':
            if not _path(val).endswith('/libgtk-nocsd.so.0'):
                raise ValueError('invalid Agenda interposer identity')
        elif key not in allowed:
            raise ValueError('unapproved native environment field: ' + key)
        if key in {'APPDIR', 'GSETTINGS_SCHEMA_DIR', 'FREERDP_ASKPASS'}:
            _path(val)
        result[key] = val
    return result


def read_policy(raw):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError('invalid native policy size')

    def object_pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError('duplicate native policy field: ' + key)
            result[key] = value
        return result

    def reject_number(_):
        raise ValueError('noninteger native policy number')

    try:
        root = json.loads(raw.decode('ascii'), object_pairs_hook=object_pairs,
                          parse_constant=reject_number, parse_float=reject_number)
    except RecursionError as exc:
        raise ValueError('native policy nesting exceeded') from exc
    # Bound traversal independently of source bytes; booleans are not ints.
    pending = [(root, 0)]
    count = 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if count > MAX_NODES or depth > 16:
            raise ValueError('native policy structure limit exceeded')
        if type(node) is dict:
            for key, value in node.items():
                text(key, empty=False)
                pending.append((value, depth + 1))
        elif type(node) is list:
            pending.extend((value, depth + 1) for value in node)
        elif type(node) is str:
            text(node)
        elif node is not None and type(node) not in (int, bool):
            raise ValueError('unsupported native policy scalar')
    fields(root, {'schema', 'environment', 'families', 'applications'}, 'native policy')
    if type(root['schema']) is not int or root['schema'] != 1:
        raise ValueError('unsupported native policy schema')
    return root


def persistent_resources(app, value):
    fields(value, RESOURCE_FIELDS, 'persistent resource')
    persistent = paths(value['paths'])
    preserve = boolean(value['preserve_modes'])
    if app == 'chatgpt' and not preserve:
        raise ValueError('ChatGPT persistent modes must be preserved')
    shared = text(value['shared_temp'])
    if shared and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', shared):
        raise ValueError('invalid native shared runtime directory')
    if app in {'chromium', 'vivaldi'} and not {'.pki/nssdb', '.local/share/pki/nssdb'} <= set(persistent):
        raise ValueError('missing browser NSS compatibility paths')
    messaging = paths(value['messaging_paths'])
    if (app == 'bitwarden' and (not messaging or not set(messaging) <= set(persistent))
            or app != 'bitwarden' and messaging):
        raise ValueError('invalid native messaging path scope')
    integration = pairs(value['integration_binds'])
    persistent_binds = pairs(value['persistent_binds'])
    unique([destination for _, destination in (*integration, *persistent_binds)], 'bind destination')
    home = []
    for path, kind in bounded_rows(value['home_mounts'], 2):
        relative_path(path)
        if type(kind) is not str or kind not in HOME_KINDS:
            raise ValueError('invalid HOME mount kind')
        home.append((path, kind))
    unique([path for path, _ in home], 'HOME mount destination')
    runtime = []
    for path, directory, required in bounded_rows(value['runtime_mounts'], 3):
        relative_path(path)
        if path.split('/')[0] in ('bus', 'labwc-session-closing', shared):
            raise ValueError('reserved native runtime resource')
        runtime.append((path, boolean(directory), boolean(required)))
    unique([path for path, _, _ in runtime], 'runtime mount destination')
    user_media = boolean(value['user_media'])
    absolute = []
    for source, destination, kind in bounded_rows(value['absolute_mounts'], 3):
        absolute_path(source)
        absolute_path(destination)
        if (type(kind) is not str or kind not in ABSOLUTE_KINDS
                or (source != destination) != (kind == 'absoluteRwPair')):
            raise ValueError('invalid native absolute mount')
        absolute.append((source, destination, kind))
    unique([destination for _, destination, _ in absolute], 'absolute mount destination')
    abs_members = []
    for member_id, req in bounded_rows(value['absolute_member_ids'], 2):
        text(member_id, empty=False)
        if not MEMBER_ID.fullmatch(member_id):
            raise ValueError('invalid native absolute member ID: ' + member_id)
        abs_members.append((member_id, boolean(req)))
    unique([member_id for member_id, _ in abs_members], 'absolute member ID')
    if len(abs_members) != len(absolute):
        raise ValueError('absolute member ID count mismatch: ' + app)
    int_members = []
    for member_id, req in bounded_rows(value['integration_members'], 2):
        text(member_id, empty=False)
        if not MEMBER_ID.fullmatch(member_id):
            raise ValueError('invalid native integration member ID: ' + member_id)
        int_members.append((member_id, boolean(req)))
    unique([member_id for member_id, _ in int_members], 'integration member ID')
    database = text(value['database_directory'])
    if database and not ID.fullmatch(database):
        raise ValueError('invalid native database directory')
    return (persistent, preserve, shared, messaging, integration, persistent_binds,
            tuple(home), tuple(runtime), user_media, tuple(absolute), tuple(abs_members),
            tuple(int_members), database)


def private_state(value):
    fields(value, {'directories', 'files'}, 'private state')
    directories = []
    for path, mode in bounded_rows(value['directories'], 2):
        relative_path(path)
        if type(mode) is not int or mode != 0o700:
            raise ValueError('invalid native private directory mode')
        directories.append(path)
    unique(directories, 'private directory')
    seeds = []
    for path, mode, seed in bounded_rows(value['files'], 3):
        relative_path(path)
        if (path.rpartition('/')[0] not in directories or path in directories
                or type(mode) is not int or mode != 0o600):
            raise ValueError('invalid native private state file')
        if seed is not None:
            absolute_path(seed)
        seeds.append((path, seed or ''))
    unique([path for path, _ in seeds], 'private state file')
    return tuple(directories), tuple(seeds)


def policy_projections(profiles, root):
    """Check all owners before emitting any individual compilation product."""
    applications = root['applications']
    by_id = {row['id']: row for row in profiles if row['id'] not in NATIVE_ONLY_IDS}
    fields(applications, by_id, 'application policy membership')
    common = fields(root['environment'], {'no_vulkan', 'wayland', 'native', 'intel', 'nvidia'},
                    'common environment')
    common = {key: environment_table(value, ACCELERATION_FIELDS if key in ('intel', 'nvidia')
                                    else GRAPHICS_FIELDS) for key, value in common.items()}
    family = root['families']
    fields(family, {'wayland_ozone', 'wayland_csd', 'vulkan_disabled', 'default_angle',
                   'nvidia_angle', 'nvidia_video', 'electron_password', 'electron_background',
                   'chromium', 'electron'}, 'family policy')
    fields(family['chromium'], {app for app, row in by_id.items() if row['family'] == 'chromium'},
           'Chromium family membership')
    fields(family['electron'], {app for app, row in by_id.items()
                               if row['family'] == 'electron'}, 'Electron family membership')

    resources, runtime_state, initial, late, required, renderers = {}, {}, {}, {}, {}, {}
    for app, record in applications.items():
        fields(record, APPLICATION_FIELDS, 'application')
        row = by_id[app]
        runtime_files = paths(record['required_runtime_files'], absolute_path)
        if len(runtime_files) > 16 or any(
                path.split('/')[1] not in ('usr', 'opt') for path in runtime_files):
            raise ValueError('invalid native required runtime file scope: ' + app)
        required[app] = runtime_files
        initial[app] = tuple(sorted(environment_table(
            record['initial_environment'], INITIAL_FIELDS, agenda=app == 'agenda').items()))
        graphics = fields(record['graphics'], {'renderer', 'library_dirs', 'intel', 'nvidia', 'final'},
                          'application graphics')
        renderer = graphics['renderer']
        if renderer not in ('opengl', 'cairo'):
            raise ValueError('invalid managed GTK renderer')
        renderers[app] = renderer
        dirs = paths(graphics['library_dirs'], _path)
        if any(':' in directory for directory in dirs):
            raise ValueError('invalid native library directory separator')
        final = environment_table(graphics['final'], MODE_FIELDS)
        for mode in ('launch', 'intel', 'nvidia'):
            values = dict(common['wayland'])
            if dirs:
                values['LD_LIBRARY_PATH'] = ':'.join(dirs)
            if mode != 'launch':
                values.update(environment_table(graphics[mode], MODE_FIELDS))
                values.update(common[mode])
            values.update(final)
            values.update(common['no_vulkan'])
            values.update(common['native'])
            values['GSK_RENDERER'] = renderer
            if renderer == 'cairo':
                values['GDK_DISABLE'] = 'vulkan,gl,egl'
            late.setdefault(app, {})[mode] = tuple(sorted(values.items()))
        if (record['resources'] is not None) != (row['normal_backend'] == 'persistent'):
            raise ValueError('persistent resource owner mismatch: ' + app)
        if record['resources'] is not None:
            resources[app] = persistent_resources(app, record['resources'])
        if record['state'] is not None:
            if app not in resources:
                raise ValueError('private state requires persistent supervisor')
            runtime_state[app] = private_state(record['state'])
        sandbox = fields(record['sandbox'], {'config', 'inner'}, 'sandbox arguments')
        if any('{' in arg or '}' in arg for key in ('config', 'inner')
               for arg in argument_sequence(sandbox[key])):
            raise ValueError('dynamic family prefix requires an explicit resolver')
        literal = record['literal_arguments']
        needs_literal = (row['family'] not in ('chromium', 'electron'))
        if (literal is not None) != needs_literal:
            raise ValueError('literal argument owner mismatch')
        if literal is not None:
            fields(literal, MODES, 'literal argument mode')
            for args in literal.values():
                argument_sequence(args)
    return resources, runtime_state, initial, late, required, renderers


def emit_session_environment(environment, private_environment):
    lines = ['## Generated fixed application environment overlays.',
             'import native_app_capabilities',
             'proc fixedLateEnvironment*(app, mode: string): seq[EnvironmentField] =',
             '  case app']
    for app, modes in sorted(environment.items()):
        if not ID.fullmatch(app):
            raise ValueError('invalid environment application identity')
        lines += ['  of ' + json.dumps(app) + ':', '    case mode']
        for mode, values in sorted(modes.items()):
            lines += ['    of ' + json.dumps(mode) + ':', '      @[' + ', '.join(
                '(name: ' + json.dumps(name) + ', value: ' + json.dumps(value) + ')'
                for name, value in values) + ']']
        lines.append('    else: raise newException(ValueError, "unknown application environment mode")')
    lines.append('  else: raise newException(ValueError, "unknown application environment identity")')
    lines += ['proc fixedPrivateEnvironment*(): seq[EnvironmentField] =',
              '  @[' + ', '.join('(name: ' + json.dumps(name) + ', value: ' + json.dumps(value) + ')'
                                 for name, value in sorted(private_environment.items())) + ']']
    return '\n'.join(lines) + '\n'


def emit_registry(profiles, resources, environment, runtime_state, required, renderers):
    """Compile deterministic Nim literals; no profile source at runtime."""
    lines = ['## Generated data-only application registry.',
             'import native_app_capabilities', 'const applicationProfiles* = [']
    for row in profiles:
        (paths, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts,
         abs_members, int_members, database) = resources.get(
            row['id'], ((), False, '', (), (), (), (), (), False, (), (), (), ''))
        state_directories, state_files = runtime_state.get(row['id'], ((), ()))
        def bind_pairs(pairs):
            return '@[' + ', '.join('(source: ' + json.dumps(source) + ', destination: ' +
                                     json.dumps(destination) + ')' for source, destination in pairs) + ']'
        literal = lambda key: json.dumps(row[key], ensure_ascii=True)
        seq = lambda key: '@[' + ', '.join(json.dumps(value) for value in row[key]) + ']'
        boolean = lambda key: 'true' if row[key] else 'false'
        needs = ', '.join(value for key, value in NEEDS.items() if row[key])
        scope = 'scopeManaged'
        default_renderer = 'cairo' if row['id'] == 'help' else renderers.get(row['id'], 'opengl')
        required_online = 'true' if row['id'] == 'chatgpt' else 'false'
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
            '    defaultRenderer: ' + json.dumps(default_renderer) + ',',
            '    requiredOnline: ' + required_online + ',',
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
            '    absoluteMemberIds: @[' + ', '.join(
                json.dumps(member_id) for member_id, _ in abs_members) + '],',
            '    absoluteMemberRequired: @[' + ', '.join(
                str(req).lower() for _, req in abs_members) + '],',
            '    integrationMembers: @[' + ', '.join(
                '(id: ' + json.dumps(member_id) + ', required: ' + str(req).lower() + ')'
                for member_id, req in int_members) + '],',
            '    databaseDirectory: ' + json.dumps(database) + ',',
            '    sharedTemp: ' + json.dumps(shared) + ',',
            '    needs: {' + needs + '}),',
        ])
    lines.append(']')
    return '\n'.join(lines) + '\n'


def string(value):
    return json.dumps(text(value, empty=False))


def sequence(values):
    return '@[' + ', '.join(string(item) for item in argument_sequence(values)) + ']'


def emit_family_contract(family, applications):
    browser_rows = family['chromium']
    electron_rows = {app: {key: value for key, value in row.items() if key != 'old_space'}
                     for app, row in family['electron'].items()}
    limits = {app: row['old_space'] for app, row in family['electron'].items()}
    if (not 1 <= len(browser_rows) <= 128 or not 1 <= len(electron_rows) <= 128
            or set(browser_rows) & set(electron_rows) or set(electron_rows) != set(limits)
            or any(type(value) is not int or not 0 < value < 2024 for value in limits.values())
            or len(set(limits.values())) != len(limits)):
        raise ValueError('invalid family membership or Electron heap policy')
    if any(not ID.fullmatch(app) for app in (*browser_rows, *electron_rows)):
        raise ValueError('invalid family application identity')

    lines = ['## Deterministic build-time family contract.', 'const']
    for key, name in (
        ('wayland_ozone', 'waylandOzone'), ('wayland_csd', 'waylandCsd'),
        ('vulkan_disabled', 'vulkanDisabled'), ('default_angle', 'defaultAngle'),
        ('nvidia_angle', 'nvidiaAngle'), ('nvidia_video', 'nvidiaVideo'),
        ('electron_password', 'electronPassword'),
        ('electron_background', 'electronBackground'),
    ):
        value = family[key]
        rendered = string(value) if key in ('wayland_csd', 'electron_password') else sequence(value)
        lines.append('  ' + name + '* = ' + rendered)
    lines += [
        'type',
        '  BrowserPolicy* = object',
        '    launchDisable*, intelFeatures*, intelDisable*, intelExtra*: seq[string]',
        '    nvidiaFeatures*, nvidiaDisable*, nvidiaExtra*, privacyDisable*: seq[string]',
        '    forceGpuRasterization*: bool',
        '  ElectronPolicy* = object',
        '    features*, disabled*, glArgs*, launchExtra*, intelExtra*, nvidiaExtra*: seq[string]',
        '    oldSpace*: int',
        '    background*, launchHeap*, customGl*: bool',
        'proc browserPolicy*(app: string): BrowserPolicy =',
        '  case app',
    ]
    browser_fields = {'launch_disable_features': 'launchDisable',
                      'intel_features': 'intelFeatures', 'intel_disable_features': 'intelDisable',
                      'intel_extra_args': 'intelExtra', 'nvidia_features': 'nvidiaFeatures',
                      'nvidia_disable_features': 'nvidiaDisable', 'nvidia_extra_args': 'nvidiaExtra',
                      'privacy_disable_features': 'privacyDisable'}
    for app, row in sorted(browser_rows.items()):
        if set(row) != set(browser_fields) | {'force_gpu_rasterization'} or type(row['force_gpu_rasterization']) is not bool:
            raise ValueError('unsupported browser family policy field')
        fields = [name + ': ' + sequence(row[key]) for key, name in browser_fields.items()]
        fields.append('forceGpuRasterization: ' + str(row['force_gpu_rasterization']).lower())
        lines += ['  of ' + string(app) + ':', '    BrowserPolicy(' + ', '.join(fields) + ')']
    lines += ['  else: raise newException(ValueError, "unknown browser family member")',
              'proc electronPolicy*(app: string): ElectronPolicy =', '  case app']
    required = {'features', 'background_activity', 'intel_extra_args', 'nvidia_extra_args'}
    optional = {'disable_features', 'gl_args', 'launch_extra_args', 'launch_heap'}
    electron_fields = {'features': 'features', 'disable_features': 'disabled',
                       'gl_args': 'glArgs', 'launch_extra_args': 'launchExtra',
                       'intel_extra_args': 'intelExtra', 'nvidia_extra_args': 'nvidiaExtra'}
    for app, row in sorted(electron_rows.items()):
        if (not required <= set(row) <= required | optional
                or type(row['background_activity']) is not bool
                or type(row.get('launch_heap', False)) is not bool):
            raise ValueError('unsupported Electron family policy field')
        fields = [name + ': ' + sequence(row.get(key, [])) for key, name in electron_fields.items()]
        fields += ['oldSpace: ' + str(limits[app]), 'background: ' + str(row['background_activity']).lower(),
                   'launchHeap: ' + str(row.get('launch_heap', False)).lower(),
                   'customGl: ' + str('gl_args' in row).lower()]
        lines += ['  of ' + string(app) + ':', '    ElectronPolicy(' + ', '.join(fields) + ')']
    lines += ['  else: raise newException(ValueError, "unknown Electron family member")',
              'proc sandboxArguments*(app: string; privacy: bool): seq[string] =', '  case app']
    for app, record in sorted(applications.items()):
        config, inner = record['sandbox']['config'], record['sandbox']['inner']
        lines += ['  of ' + string(app) + ':',
                  '    if privacy: ' + sequence(inner) + ' else: ' + sequence(config + inner)]
    lines += ['  else: raise newException(ValueError, "unknown sandbox family member")',
              'proc literalArguments*(app, mode: string): seq[string] =', '  case app']
    for app, record in sorted(applications.items()):
        values = record['literal_arguments']
        if values is None:
            continue
        lines += ['  of ' + string(app) + ':', '    case mode']
        for mode in MODES:
            lines.append('    of ' + string(mode) + ': ' + sequence(values[mode]))
        lines.append('    else: raise newException(ValueError, "unknown literal argument mode")')
    lines += ['  else: raise newException(ValueError, "unknown literal argument member")']
    return '\n'.join(lines) + '\n'


def compile_policy(capabilities: bytes, policy: bytes, *, families=True, session_environment=False):
    """Return all required native modules only after complete policy admission."""
    profiles = validate_profiles(capabilities)
    root = read_policy(policy)
    resources, state, initial, late, required, renderers = policy_projections(profiles, root)
    # Validate family data even for a session-only owner. No invalid record
    # can be hidden by choosing a compiler entrypoint that does not consume it.
    family = emit_family_contract(root['families'], root['applications'])
    products = {'native_app_registry.nim': emit_registry(profiles, resources, initial, state, required, renderers)}
    if families:
        products['native_family_contract.nim'] = family
    if session_environment:
        products['native_session_environment_contract.nim'] = emit_session_environment(late, root['environment']['native'])
    return {name: content.encode('ascii') for name, content in products.items()}
