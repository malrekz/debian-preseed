#!/usr/bin/python3
"""Validate rendered native menus during installation; never install this tool."""
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import types
import xml.etree.ElementTree as ET


def read(path, limit):
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError('unsafe rendered menu ancestry')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid or before.st_nlink != 1
                or before.st_mode & 0o022 or before.st_size > limit):
            raise ValueError('unsafe rendered menu file')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_nlink,
                              value.st_mtime_ns, value.st_ctime_ns)
    if len(data) != before.st_size or not identity(before) == identity(after) == identity(path.lstat()):
        raise ValueError('rendered menu changed during validation')
    if (b'__' + b'INSTALLER_') in data or (b'__' + b'THEME_') in data or b'\0' in data:
        raise ValueError('rendered menu has unresolved or invalid data')
    return data


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate native menu configuration key')
        result[key] = value
    return result


def load_contract(path, name):
    # Only the system-menu backend is loaded from its installed location.
    # The dispatcher and status contracts are private compiler inputs.
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(read(path, 65536), str(path), 'exec'), vars(module))
    return module


def validate_dispatch(runner, dispatcher, system_menu, arguments):
    command, _output = dispatcher.normalize_command(arguments)
    if command[0] == str(runner.with_name('labwc-system-menu-action')):
        if not system_menu.action_allowed(command[1:]):
            raise ValueError('unknown system-menu backend action: ' + command[1])
    return command


def callback_words(command):
    # Waybar hands commands to a shell. Only literal words and quoting are
    # needed by the authored assets; reject expansion and shell operators
    # before checking argv. In particular, shlex.split alone is insufficient.
    if (not isinstance(command, str) or not 1 <= len(command) <= 1024
            or re.fullmatch(r"[A-Za-z0-9._+@%=:,/ ~'\"-]+", command) is None):
        raise ValueError('invalid Waybar callback text')
    words = shlex.split(command)
    if not words:
        raise ValueError('empty Waybar callback')
    return words


def validate_native_callback(runner, module_name, key, arguments):
    # The remaining direct routes are native enum values, an existence
    # check, a read-only LuaJIT status reader and managed app launchers.
    # Favorite selection is a fixed native GIO route. The file-manager
    # favorite uses the effective desktop MIME association, not raw argv.
    local_bin = runner.parent.parent / 'bin'
    system_bin = local_bin.parent.parent / 'bin'
    favorite = str(runner.with_name('labwc-desktop-favorite'))
    direct = {
        ('wlr/taskbar', 'on-click'): ['minimize-raise'],
        ('wlr/taskbar', 'on-click-right'): ['minimize-raise'],
        ('wlr/taskbar', 'on-click-middle'): ['close'],
        ('ext/workspaces', 'on-click'): ['activate'],
        ('custom/launcher', 'exec'): [str(runner.with_name('labwc-waybar-launcher-state'))],
        ('custom/tomat', 'exec-if'): [str(system_bin / 'test'), '-x', str(system_bin / 'tomat')],
        ('custom/app-files', 'on-click'): [favorite, 'files'],
        ('custom/app-notes', 'on-click'): [favorite, 'notes'],
        ('custom/app-sleek', 'on-click'): [favorite, 'sleek'],
        ('custom/app-tuta', 'on-click'): [favorite, 'tuta'],
        ('custom/app-terminal', 'on-click'): [favorite, 'terminal'],
    }
    if direct.get((module_name, key)) == arguments:
        return
    raise ValueError('unknown direct Waybar callback: ' + module_name + '/' + key)


def validate_callbacks(runner, dispatcher, system_menu, status, value, module_name=''):
    callbacks = [(key, command) for key, command in value.items()
                 if key.startswith('on-') or key in ('exec', 'exec-if')]
    nested = value.get('actions', {})
    if not isinstance(nested, dict):
        raise ValueError('invalid native module action mapping')
    callbacks.extend(nested.items())
    for key, command in callbacks:
        arguments = callback_words(command)
        if arguments[0] == str(runner):
            if key in ('exec', 'exec-if'):
                raise ValueError('action dispatcher cannot own a status reader')
            validate_dispatch(runner, dispatcher, system_menu, arguments[1:])
        elif arguments[0] == str(runner.with_name('labwc-waybar-exec')):
            direct = arguments[1:2] == ['--direct']
            if direct == (key in ('exec', 'exec-if')):
                raise ValueError('Waybar direct and status callback roles differ')
            resolved = status.command(arguments[1:])
            if resolved[0].endswith('/labwc-webapp-manager') and (
                    module_name not in ('custom/system', 'custom/settings')
                    or key != 'on-click-right-release'):
                raise ValueError('Web Apps Manager Waybar toggle is restricted to Quick Settings right-release')
        else:
            validate_native_callback(runner, module_name, key, arguments)


def validate_entries(root, runner, dispatcher, system_menu, status, module, used_menus):
    menus = 0
    # Some authored fragments contain related modules, such as system/settings.
    if not isinstance(module, dict) or not 1 <= len(module) <= 16:
        raise ValueError('invalid rendered module identity')
    for module_name, value in module.items():
        if not isinstance(value, dict):
            raise ValueError('invalid rendered module configuration')
        validate_callbacks(runner, dispatcher, system_menu, status, value, module_name)
        if 'menu-actions' not in value:
            continue
        event, actions, filename = value.get('menu'), value['menu-actions'], value.get('menu-file')
        popup = module_name.removeprefix('custom/')
        popup_owner = (module_name == 'custom/' + popup and popup in dispatcher.MENU_BUTTONS
                       and value.get('on-click-release') == str(runner) + ' --menu=' + popup)
        if popup_owner:
            if event is not None or 'on-click' in value or 'on-click' in value.get('actions', {}):
                raise ValueError('popup menu must have exactly one registered release-event owner')
            validate_dispatch(runner, dispatcher, system_menu, ['--menu=' + popup])
        elif (event not in ('on-click', 'on-click-right', 'on-click-middle')
                or event in value or event + '-release' in value
                or event in value.get('actions', {})):
            raise ValueError('native menu must have exactly one registered press-event owner')
        if (not isinstance(actions, dict) or not actions or len(actions) > 128
                or not isinstance(filename, str)
                or re.fullmatch(r'~/.config/waybar/gtk/[a-z][a-z-]*-menu\.xml', filename) is None):
            raise ValueError('invalid canonical menu contract')
        data = read(root / 'gtk' / filename.rsplit('/', 1)[1], 524288)
        used_menus.add(filename.rsplit('/', 1)[1])
        if b'<!DOCTYPE' in data or b'<!ENTITY' in data:
            raise ValueError('native menu cannot declare entities')
        tree = ET.fromstring(data)
        identifiers = [node.get('id') for node in tree.iter('object') if node.get('id')]
        roots = tree.findall('./object[@class="GtkMenu"][@id="menu"]')
        if (len(roots) != 1 or len(identifiers) != len(set(identifiers))
                or any(node is not roots[0] and node.get('class') != 'GtkAccelGroup'
                       for node in tree.findall('./object'))):
            raise ValueError('duplicate GtkBuilder identity or invalid menu root')
        groups = {node.get('id') for node in tree.findall('./object[@class="GtkAccelGroup"]')}
        if not groups or None in groups:
            raise ValueError('missing named GTK accelerator group')
        for menu in roots[0].iter('object'):
            if menu.get('class') == 'GtkMenu':
                accel = menu.find('./property[@name="accel-group"]')
                if accel is None or accel.text not in groups:
                    raise ValueError('native menu has no valid GTK accelerator group')
        leaves = [node for node in roots[0].iter('object') if node.get('class') == 'GtkMenuItem'
                  and node.find('./child[@type="submenu"]') is None]
        leaf_ids = [node.get('id') for node in leaves]
        if not all(leaf_ids) or set(leaf_ids) != set(actions):
            raise ValueError('missing, unknown, wrong-type or unused native menu action')
        for action_id, command in actions.items():
            if (re.fullmatch(r'[a-z][a-z0-9_]{0,63}', action_id) is None
                    or not isinstance(command, str) or len(command) > 512):
                raise ValueError('invalid native menu action identity')
            arguments = callback_words(command)
            if arguments.pop(0) != str(runner):
                raise ValueError('native menu action bypasses the fixed dispatcher')
            validate_dispatch(runner, dispatcher, system_menu, arguments)
        menus += 1
    return menus


def validate(root, runner, dispatcher, status):
    # The compiler supplies authenticated private build definitions; the
    # installed runner and status paths are exclusively ELF destinations.
    system_menu = load_contract(runner.with_name('labwc-system-menu-action'), 'installer_system_menu')
    menus = 0
    used_menus = set()
    for index, path in enumerate(sorted((root / 'modules').iterdir())):
        if index >= 128:
            raise ValueError('native menu module count exceeds bound')
        module = json.loads(read(path, 262144), object_pairs_hook=unique)
        menus += validate_entries(root, runner, dispatcher, system_menu, status, module, used_menus)
    available = list((root / 'gtk').iterdir())
    if len(available) > 128 or not menus or used_menus != {path.name for path in available}:
        raise ValueError('missing or unused canonical native menu assets')
    return menus

