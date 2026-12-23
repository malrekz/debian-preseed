"""Use only the managed KWallet Secret Service on the desktop user's bus.

Never activate a provider implicitly, or redirect a credential to a replacement
owner. Callers retain their own operation deadlines and unlock policy.
"""
import os
from pathlib import Path
import re
import stat


class ProviderUnavailable(RuntimeError):
    """No verified managed wallet is available."""


BUS_NAME = 'org.freedesktop.secrets'
DBUS_NAME = 'org.freedesktop.DBus'
DBUS_PATH = '/org/freedesktop/DBus'
MANAGER = 'org.freedesktop.systemd1'
WALLET_UNIT = '/org/freedesktop/systemd1/unit/labwc_2dkwallet_2dportal_2eservice'


def verified_owner(call):
    """Verify the unique bus owner against the user manager's wallet MainPID."""
    pid = call(MANAGER, WALLET_UNIT, 'org.freedesktop.DBus.Properties',
               'Get', '(ss)', ('org.freedesktop.systemd1.Service', 'MainPID'), '(v)')
    if type(pid) is not int or pid <= 1:
        raise ProviderUnavailable('managed wallet is inactive')
    owner = call(DBUS_NAME, DBUS_PATH, DBUS_NAME, 'GetNameOwner',
                 '(s)', (BUS_NAME,), '(s)')
    if not isinstance(owner, str) or not re.fullmatch(r':[0-9]+\.[0-9]+', owner):
        raise ProviderUnavailable('invalid wallet bus owner')
    actual = call(DBUS_NAME, DBUS_PATH, DBUS_NAME, 'GetConnectionUnixProcessID',
                  '(s)', (owner,), '(u)')
    if actual != pid:
        raise ProviderUnavailable('Secret Service is not the managed wallet')
    return owner


class ManagedWallet:
    def __init__(self, connection, Gio, GLib, Secret):
        self.connection = connection
        self.Gio = Gio
        self.GLib = GLib
        self.owner = verified_owner(self.call)
        # A unique name cannot activate a different Secret Service provider.
        try:
            self.service = Secret.Service.open_sync(
                Secret.Service.__gtype__, self.owner,
                Secret.ServiceFlags.OPEN_SESSION | Secret.ServiceFlags.LOAD_COLLECTIONS, None)
        except GLib.Error:
            raise ProviderUnavailable('managed wallet cannot open a secret session') from None
        if self.service is None:
            raise ProviderUnavailable('managed wallet returned no secret session')
        self.verify()

    def call(self, name, path, interface, method, signature, args, reply):
        try:
            result = self.connection.call_sync(
                name, path, interface, method, self.GLib.Variant(signature, args),
                self.GLib.VariantType.new(reply),
                self.Gio.DBusCallFlags.NO_AUTO_START, 2000, None)
            return result.unpack()[0]
        except self.GLib.Error:
            raise ProviderUnavailable('managed wallet ownership check unavailable') from None

    def verify(self):
        if verified_owner(self.call) != self.owner:
            raise ProviderUnavailable('managed wallet owner changed')


def open_managed_wallet():
    uid = os.getuid()
    runtime = Path('__INSTALLER_PATH_DIR_RUN_USER__') / str(uid)
    try:
        info = runtime.lstat()
        bus = (runtime / 'bus').lstat()
    except OSError:
        raise ProviderUnavailable('desktop session bus unavailable') from None
    if (uid == 0 or uid != os.geteuid()
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o700
            or not stat.S_ISSOCK(bus.st_mode) or bus.st_uid != uid or bus.st_nlink != 1
            or os.environ.get('XDG_RUNTIME_DIR') != str(runtime)
            or os.environ.get('DBUS_SESSION_BUS_ADDRESS') != f'unix:path={runtime}/bus'):
        raise ProviderUnavailable('invalid desktop session bus')
    import gi
    gi.require_version('Secret', '1')
    from gi.repository import Gio, GLib, Secret
    try:
        connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    except GLib.Error:
        raise ProviderUnavailable('desktop session bus connection failed') from None
    return ManagedWallet(connection, Gio, GLib, Secret)
