"""Data-only fixture for the closed native base environment packet.

No account lookup, host paths, files or external commands are accessed.
"""
import os


def base_environment(managed_path: str, **extra: str) -> dict[str, str]:
    home = '/home/fixture'
    values = {
        'PATH': managed_path, 'USER': 'fixture', 'LOGNAME': 'fixture',
        'SHELL': '/bin/sh', 'HOME': home, 'XDG_RUNTIME_DIR': '/run/user/1000',
        'XDG_CONFIG_HOME': home + '/.config', 'XDG_CACHE_HOME': home + '/.cache',
        'XDG_DATA_HOME': home + '/.local/share', 'XDG_STATE_HOME': home + '/.local/state',
        'WAYLAND_DISPLAY': 'wayland-7', 'XDG_SESSION_TYPE': 'wayland',
        'XDG_CURRENT_DESKTOP': 'labwc:wlroots', 'XDG_SESSION_DESKTOP': 'labwc',
        'DESKTOP_SESSION': 'labwc', 'FONTCONFIG_FILE': '/etc/fonts/fonts.conf',
        'FONTCONFIG_PATH': '/etc/fonts', 'GTK_CSD': '0', 'QT_QPA_PLATFORMTHEME': 'qt6ct',
        'QT_WAYLAND_DISABLE_WINDOWDECORATION': '1', 'SDL_VIDEODRIVER': 'wayland',
        'CLUTTER_BACKEND': 'wayland', 'GTK_A11Y': 'none', 'NO_AT_BRIDGE': '1',
    }
    values.update(extra)
    return values


def initial_environment(values: dict[str, str], app: str) -> dict[str, str]:
    # The isolated Python regression oracle deliberately reproduces the old
    # overlay order independently of the compiled native implementation.
    from labwc_managed_app.profiles import APPS
    profile = APPS[app]
    result = {**values, **profile['env']}
    if profile.get('database_state_directory'):
        account = '/pool/db/' + values['USER']
        state = account + '/' + profile['database_state_directory']
        result['DEVOPS_DATABASE_HOME'] = account
        for key, leaf in (('XDG_CACHE_HOME', 'cache'), ('XDG_CONFIG_HOME', 'config'),
                          ('XDG_DATA_HOME', 'data'), ('XDG_STATE_HOME', 'state')):
            result[key] = state + '/' + leaf
        if app == 'qoredb':
            result['QOREDB_CONFIG_DIR'] = state + '/config'
    return result


def late_environment(app: str, mode: str) -> dict[str, str]:
    from labwc_managed_app import runtime
    from labwc_managed_app.profiles import APPS
    profile = APPS[app]
    mode = {'pure-privacy': 'launch', 'temporary': 'intel'}.get(mode, mode)
    values = dict(runtime.MANAGED_WAYLAND_OPENGL_ENVIRONMENT)
    if profile.get('library_dirs'):
        values['LD_LIBRARY_PATH'] = os.pathsep.join(profile['library_dirs'])
    if mode == 'intel':
        values.update(profile.get('intel_env', {}))
        values.update(runtime.INTEL_ACCELERATION_ENV)
    elif mode == 'nvidia':
        values.update(profile.get('nvidia_env', {}))
        values.update(runtime.NVIDIA_ACCELERATION_ENV)
    values.update(profile.get('final_env', {}))
    values.update(runtime.MANAGED_NO_VULKAN_ENVIRONMENT)
    if app not in {'discord', 'zoom'}:
        values.update(runtime.MANAGED_NATIVE_OPENGL_ENVIRONMENT)
    values['GSK_RENDERER'] = profile.get('gsk_renderer', 'opengl')
    if values['GSK_RENDERER'] == 'cairo':
        values['GDK_DISABLE'] = 'vulkan,gl,egl'
    return values


def encode_environment(values: dict[str, str], app: str, mode: str = 'launch') -> bytes:
    def section(fields):
        return b''.join(os.fsencode(name + '=' + value) + b'\0' for name, value in fields.items())
    return (f'LABWC_NATIVE_ENVIRONMENT_V3={app}:{mode}'.encode('ascii') + b'\0'
            + section(initial_environment(values, app)) + b'LABWC_NATIVE_FINAL_ENVIRONMENT_V3\0'
            + section(late_environment(app, mode)))
