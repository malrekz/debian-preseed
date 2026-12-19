"""Compile family literals from the legacy AST without importing it.

Only the named constants and dictionaries used by the native adapters are
accepted. This is a migration bridge, not an unrestricted Python evaluator.
"""
from __future__ import annotations

import ast
import json
import re

MAX_BYTES = 256 * 1024
APP_ID = re.compile(r'[a-z][a-z0-9-]{0,63}\Z')


def assignments(raw):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError('invalid family reference size')
    result = {}
    for statement in ast.parse(raw).body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    if target.id in result:
                        raise ValueError('duplicate family reference declaration')
                    result[target.id] = statement.value
    return result


def literal(node, names, depth=0):
    if depth > 16:
        raise ValueError('family reference nesting exceeded')
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.Constant) and type(node.value) in (str, bool, int):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [literal(item, names, depth+1) for item in node.elts]
    if isinstance(node, ast.Dict):
        result = {}
        for key, value in zip(node.keys, node.values):
            if key is None:
                raise ValueError('unexpected family reference dictionary spread')
            key = literal(key, names, depth+1)
            if type(key) is not str or key in result:
                raise ValueError('duplicate or invalid family reference key')
            result[key] = literal(value, names, depth+1)
        return result
    raise ValueError('nonliteral family policy expression')


def string(value):
    if (type(value) is not str or not value or len(value) > 4096
            or any(not 32 <= ord(ch) < 127 for ch in value)):
        raise ValueError('invalid family argument literal')
    return json.dumps(value)


def sequence(values):
    if type(values) is not list or len(values) > 128:
        raise ValueError('invalid family argument sequence')
    return '@[' + ', '.join(string(item) for item in values) + ']'


def read_fields(node):
    if not isinstance(node, ast.Dict):
        raise ValueError('expected literal profile dictionary')
    result = {}
    for key, value in zip(node.keys, node.values):
        if key is None:
            if not isinstance(value, ast.Name) or value.id != 'NATIVE_VETH_SANDBOX_DEFAULTS':
                raise ValueError('unexpected sandbox reference spread')
            continue
        if not isinstance(key, ast.Constant) or type(key.value) is not str or key.value in result:
            raise ValueError('invalid sandbox reference field')
        result[key.value] = value
    return result


def emit_family_contract(runtime, browsers, electron, profiles):
    shared = assignments(runtime)
    browser = assignments(browsers)
    electron = assignments(electron)
    profiles = assignments(profiles)
    constants = {}
    for name in ('WAYLAND_OZONE_ARGS', 'WAYLAND_CSD_FEATURE', 'VULKAN_DISABLE_FEATURES',
                 'ANGLE_GL_ARGS', 'NVIDIA_ANGLE_GL_ARGS', 'NVIDIA_VIDEO_ARGS'):
        constants[name] = literal(shared[name], {})
    for name in ('EDGE_ON_DEVICE_MODEL_DISABLE_FEATURE',):
        constants[name] = literal(browser[name], constants)
    for name in ('ELECTRON_PASSWORD_STORE', 'ELECTRON_BACKGROUND_ACTIVITY_ARGS',
                 'ELECTRON_OLD_SPACE_SIZE_MB'):
        constants[name] = literal(electron[name], constants)
    browser_rows = literal(browser['BROWSER_PROFILES'], constants)
    electron_rows = literal(electron['ELECTRON_PROFILES'], constants)
    limits = constants['ELECTRON_OLD_SPACE_SIZE_MB']
    if (not 1 <= len(browser_rows) <= 128 or not 1 <= len(electron_rows) <= 128
            or set(browser_rows) & set(electron_rows) or set(electron_rows) != set(limits)
            or len(set(limits.values())) != len(limits)
            or any(type(value) is not int or not 0 < value < 2024 for value in limits.values())):
        raise ValueError('invalid family membership or Electron heap policy')
    if any(not APP_ID.fullmatch(app) for app in (*browser_rows, *electron_rows)):
        raise ValueError('invalid family application identity')

    lines = ['## Deterministic build-time family contract.', 'const']
    for key, name in (
        ('WAYLAND_OZONE_ARGS', 'waylandOzone'), ('WAYLAND_CSD_FEATURE', 'waylandCsd'),
        ('VULKAN_DISABLE_FEATURES', 'vulkanDisabled'), ('ANGLE_GL_ARGS', 'defaultAngle'),
        ('NVIDIA_ANGLE_GL_ARGS', 'nvidiaAngle'), ('NVIDIA_VIDEO_ARGS', 'nvidiaVideo'),
        ('ELECTRON_PASSWORD_STORE', 'electronPassword'),
        ('ELECTRON_BACKGROUND_ACTIVITY_ARGS', 'electronBackground'),
    ):
        value = constants[key]
        lines.append('  ' + name + '* = ' + (sequence(value) if type(value) is list else string(value)))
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
    default = read_fields(profiles['NATIVE_VETH_SANDBOX_DEFAULTS'])
    sandboxes = read_fields(profiles['PERSISTENT_SANDBOX_CONFIG'])
    # Compile the exact mode and sandbox argument contracts for all declared
    # members. Dynamic templates require an explicit native resolver.
    apps = read_fields(profiles['APPS'])
    family_apps = set(browser_rows) | set(electron_rows)
    if not family_apps <= set(apps) or not set(sandboxes) <= set(apps):
        raise ValueError('family profile membership differs from the application catalog')
    def require_call(node, function, arguments):
        if (not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name)
                or node.func.id != function or node.keywords
                or [literal(arg, {}) for arg in node.args] != arguments):
            raise ValueError('family constructor drift: ' + function)

    for app in sorted(family_apps):
        fields = read_fields(apps[app])
        function = 'browser_args' if app in browser_rows else 'electron_args'
        for field, mode in (('args', 'launch'), ('intel_args', 'intel'), ('nvidia_args', 'nvidia')):
            require_call(fields[field], function, [app, mode])
        if app in electron_rows and ('privacy_args' in fields or literal(fields['pure_privacy'], {})):
            require_call(fields.get('privacy_args'), 'electron_privacy_args', [app])
    for app in sorted(apps):
        fields = read_fields(sandboxes[app]) if app in sandboxes else {}
        config = literal(fields.get('config_args', default['config_args']), {})
        inner = literal(fields.get('inner_sandbox_args', default['inner_sandbox_args']), {})
        if any('{' in item or '}' in item for item in config + inner):
            raise ValueError('dynamic family prefix requires an explicit resolver')
        lines += ['  of ' + string(app) + ':',
                  '    if privacy: ' + sequence(inner) + ' else: ' + sequence(config + inner)]
    lines += ['  else: raise newException(ValueError, "unknown sandbox family member")',
              'proc literalArguments*(app, mode: string): seq[string] =', '  case app']
    # Native GTK, Qt, Mozilla, SDL, multimedia and generic applications
    # already have literal argv policies. Keep their exact mode-specific
    # values; no Chromium switch is inferred from a toolkit label.
    for app in sorted(set(apps) - family_apps):
        fields = read_fields(apps[app])
        normal = literal(fields['args'], {})
        values = {'launch': normal}
        for mode, field in (('intel', 'intel_args'), ('nvidia', 'nvidia_args'),
                            ('pure-privacy', 'privacy_args')):
            values[mode] = literal(fields[field], {}) if field in fields else normal
        lines += ['  of ' + string(app) + ':', '    case mode']
        for mode, value in values.items():
            lines.append('    of ' + string(mode) + ': ' + sequence(value))
        lines.append('    else: raise newException(ValueError, "unknown literal argument mode")')
    lines += ['  else: raise newException(ValueError, "unknown literal argument member")']
    return '\n'.join(lines) + '\n'
