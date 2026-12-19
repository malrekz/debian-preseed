package AndroidADB::Config;

use strict;
use warnings;

use Cwd qw(abs_path);
use Fcntl qw(O_CLOEXEC O_NOFOLLOW O_RDONLY S_ISDIR S_ISREG);
use File::Spec;
use Digest::SHA;
use JSON::PP qw(decode_json);
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Types::Standard qw(HashRef Int Str);

use AndroidADB::Validation qw(fail require_value);

my %TOOL_CANDIDATES = (
    ffprobe => ['__INSTALLER_PATH_DIR_USR__/bin/ffprobe'],
    adb => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/adb',
        '__INSTALLER_PATH_DIR_USR__/bin/adb',
        '/bin/adb',
    ],
    df => [
        '__INSTALLER_PATH_DIR_USR__/bin/df',
        '/bin/df',
    ],
    fastboot => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/fastboot',
        '__INSTALLER_PATH_DIR_USR__/bin/fastboot',
        '/bin/fastboot',
    ],
    notify_send => [
        '__INSTALLER_PATH_DIR_USR__/bin/notify-send',
        '/bin/notify-send',
    ],
    samloader => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/samloader',
        '__INSTALLER_PATH_DIR_USR__/bin/samloader',
        '/bin/samloader',
    ],
    scrcpy => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/scrcpy',
        '__INSTALLER_PATH_DIR_USR__/bin/scrcpy',
        '/bin/scrcpy',
    ],
    systemctl => [
        '__INSTALLER_PATH_DIR_USR__/bin/systemctl',
        '/bin/systemctl',
    ],
    samsung_extractor => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-samsung-firmware-extract',
    ],
    ss => [
        '__INSTALLER_PATH_DIR_USR__/bin/ss',
        '/bin/ss',
    ],
    terminal => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal',
    ],
    wayland_app => [
        '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app',
    ],
    timeout => [
        '__INSTALLER_PATH_DIR_USR__/bin/timeout',
        '/bin/timeout',
    ],
);

has runtime_dir => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has home => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has server_marker => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has tool_paths => (
    is       => 'ro',
    isa      => HashRef,
    required => 1,
);

has adb_server_socket => (
    is      => 'lazy',
    isa     => Str,
    builder => '_build_adb_server_socket',
);

has adb_probe_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 6 },
);

has adb_start_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 20 },
);

has adb_command_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 120 },
);

has adb_wait_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 60 },
);

has adb_transfer_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 900 },
);

has adb_backup_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 14_400 },
);

has adb_backup_headroom_kib => (
    is      => 'ro',
    isa     => Int,
    default => sub { 1_048_576 },
);

has adb_output_reserve_kib => (
    is      => 'ro',
    isa     => Int,
    default => sub { 1_048_576 },
);

has adb_transfer_max_bytes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 8 * 1024 * 1024 * 1024 },
);

has adb_transfer_max_files => (
    is      => 'ro',
    isa     => Int,
    default => sub { 100_000 },
);

has adb_bugreport_max_bytes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 512 * 1024 * 1024 },
);

has samsung_download_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 21_600 },
);

has samsung_flash_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 14_400 },
);

has samsung_download_wait_seconds => (
    is      => 'ro',
    isa     => Int,
    default => sub { 90 },
);

has samsung_download_minimum_free_kib => (
    is      => 'ro',
    isa     => Int,
    default => sub { 16_777_216 },
);

has samsung_firmware_format => (
    is      => 'ro',
    isa     => Str,
    default => sub { 'samsung-firmware-v1' },
);

sub from_environment {
    my ($class) = @_;

    require_value($> != 0, 'labwc-adb-action must run as the logged-in desktop user');

    for my $override (qw(
        ADB_SERVER_SOCKET ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT ANDROID_SERIAL
        ADB_TRACE ADB_VENDOR_KEYS ANDROID_HOME ANDROID_SDK_ROOT ADB_MDNS_AUTO_CONNECT
    )) {
        require_value(
            !defined($ENV{$override}) || $ENV{$override} eq q{},
            "$override overrides are not supported by the managed launcher",
        );
    }

    my @account = getpwuid($<);
    require_value(scalar(@account), "desktop account is unavailable for UID $<");
    my ($account_uid, $account_home) = @account[2, 7];
    require_value(
        defined($account_uid) && $account_uid == $<,
        "desktop account does not match UID $<",
    );
    my $runtime_dir = File::Spec->catdir('__INSTALLER_PATH_DIR_RUN_USER__', $<);
    _validate_runtime_dir($runtime_dir, $<);
    my $bus_path = File::Spec->catfile($runtime_dir, 'bus');
    my @bus_metadata = lstat($bus_path);
    require_value(
        @bus_metadata
            && (($bus_metadata[2] & 0170000) == 0140000)
            && $bus_metadata[4] == $<
            && $bus_metadata[3] == 1,
        'ADB user bus socket is unavailable or unsafe',
    );
    _validate_home($account_home, $<);

    my %tool_paths;
    for my $tool (qw(adb df ss timeout)) {
        $tool_paths{$tool} = _resolve_tool($tool, 1);
    }
    for my $tool (qw(fastboot notify_send samloader scrcpy samsung_extractor systemctl terminal wayland_app)) {
        $tool_paths{$tool} = _resolve_tool($tool, 0);
    }

    return $class->new(
        runtime_dir   => $runtime_dir,
        home          => $account_home,
        server_marker => File::Spec->catfile($runtime_dir, 'labwc-adb-server.managed'),
        tool_paths    => \%tool_paths,
    );
}

sub _build_adb_server_socket {
    my ($self) = @_;
    return File::Spec->catfile($self->runtime_dir, 'adb-server.sock');
}

sub adb_server_endpoint {
    my ($self) = @_;
    return 'localfilesystem:' . $self->adb_server_socket;
}

sub scrcpy_server_path {
    my ($self) = @_;
    my $client = $self->tool('scrcpy');
    return undef if !defined($client);
    $client =~ s{/[^/]+\z}{};
    return File::Spec->catfile($client, 'scrcpy-server');
}

sub validate_scrcpy_installation {
    my ($self) = @_;
    my $client = $self->require_tool('scrcpy', 'scrcpy is not installed');
    my $server = $self->scrcpy_server_path;
    require_value(defined($server), 'scrcpy server path is unavailable');
    my $metadata_path = File::Spec->catfile(
        '__INSTALLER_PATH_DIR_USR_LOCAL_SHARE_DOC__', 'scrcpy', 'INSTALLATION.json',
    );
    _validate_scrcpy_parent($client, 'scrcpy client');
    _validate_scrcpy_parent($metadata_path, 'scrcpy installation receipt');
    my $metadata_fh = _open_scrcpy_file(
        $metadata_path, 0o644, 'scrcpy installation receipt', 65_536,
    );
    binmode $metadata_fh;
    local $/;
    my $metadata_text = <$metadata_fh>;
    close $metadata_fh or fail("cannot close scrcpy installation receipt: $!");
    my $metadata = eval { decode_json($metadata_text // q{}) };
    ref($metadata) eq 'HASH' or fail('scrcpy installation receipt is invalid JSON');
    require_value(
        defined($metadata->{format}) && $metadata->{format} == 1
            && defined($metadata->{version}) && $metadata->{version} =~ /\A[0-9]+\.[0-9]+\.[0-9]+\z/
            && defined($metadata->{files}) && ref($metadata->{files}) eq 'HASH',
        'scrcpy installation receipt has an invalid schema',
    );
    my $files = $metadata->{files};
    for my $entry (
        [$client, 0o755, 'scrcpy client'],
        [$server, 0o644, 'scrcpy-server'],
    ) {
        my ($path, $mode, $label) = @{$entry};
        _validate_scrcpy_parent($path, $label);
        my $artifact_fh = _open_scrcpy_file($path, $mode, $label, undef);
        my @stat = stat($artifact_fh);
        @stat or fail("cannot stat managed $label");
        my $record = $files->{$path};
        ref($record) eq 'HASH'
            or fail("scrcpy installation receipt does not describe $label");
        require_value(
            defined($record->{bytes}) && $record->{bytes} =~ /\A[0-9]+\z/
                && $record->{bytes} == $stat[7],
            "$label size differs from its installation receipt",
        );
        require_value(
            defined($record->{mode}) && $record->{mode} eq sprintf('%04o', $mode),
            "$label mode differs from its installation receipt",
        );
        require_value(
            defined($record->{sha256}) && $record->{sha256} =~ /\A[0-9a-f]{64}\z/
                && $record->{sha256} eq _sha256_handle($artifact_fh, $label),
            "$label content differs from its installation receipt",
        );
        close $artifact_fh or fail("cannot close managed $label: $!");
    }
    return ($client, $server);
}

sub _validate_scrcpy_parent {
    my ($path, $label) = @_;
    my $parent = $path;
    $parent =~ s{/[^/]+\z}{};
    $parent = '/' if $parent eq q{};
    while (1) {
        my @metadata = lstat($parent);
        require_value(
            @metadata && S_ISDIR($metadata[2]) && $metadata[4] == 0
                && ($metadata[2] & 0o022) == 0 && !-l $parent,
            "$label parent directory is absent or unsafe",
        );
        last if $parent eq '/';
        $parent =~ s{/[^/]+\z}{};
        $parent = '/' if $parent eq q{};
    }
}

sub _open_scrcpy_file {
    my ($path, $mode, $label, $max_bytes) = @_;
    my @metadata = lstat($path);
    require_value(
        @metadata && S_ISREG($metadata[2]) && $metadata[4] == 0
            && $metadata[3] == 1 && ($metadata[2] & 0o022) == 0
            && ($metadata[2] & 0o777) == $mode && $metadata[7] > 0
            && (!defined($max_bytes) || $metadata[7] <= $max_bytes),
        "$label is absent, foreign, or not a managed regular file",
    );
    sysopen my $fh, $path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC
        or fail("cannot read managed $label: $!");
    my @opened = stat($fh);
    require_value(
        @opened && S_ISREG($opened[2]) && $opened[4] == 0 && $opened[3] == 1
            && $opened[0] == $metadata[0] && $opened[1] == $metadata[1]
            && ($opened[2] & 0o022) == 0 && ($opened[2] & 0o777) == $mode
            && $opened[7] == $metadata[7]
            && (!defined($max_bytes) || $opened[7] <= $max_bytes),
        "$label changed while it was opened",
    );
    return $fh;
}

sub _sha256_handle {
    my ($fh, $label) = @_;
    binmode $fh;
    my $digest = Digest::SHA->new(256);
    while (1) {
        my $count = read($fh, my $chunk, 1_048_576);
        defined($count) or fail("cannot hash managed $label: $!");
        last if $count == 0;
        $digest->add($chunk);
    }
    return $digest->hexdigest;
}

sub tool {
    my ($self, $name) = @_;
    return $self->tool_paths->{$name};
}

sub require_tool {
    my ($self, $name, $message) = @_;
    my $path = $self->tool($name);
    return $path if defined($path) && $path ne q{};
    fail($message // "required Android Debug Bridge command is not installed: $name");
}

sub output_root {
    my ($self) = @_;
    return File::Spec->catdir($self->home, 'Android', 'adb');
}

sub _validate_runtime_dir {
    my ($runtime_dir, $uid) = @_;
    require_value(
        (
            defined($runtime_dir)
                && !ref($runtime_dir)
                && !!($runtime_dir =~ m{\A/})
        ),
        'ADB runtime directory must be an absolute path',
    );
    my @metadata = lstat($runtime_dir);
    require_value(
        (
            @metadata
                && S_ISDIR($metadata[2])
                && $metadata[4] == $uid
                && !-l $runtime_dir
                && ($metadata[2] & 0o077) == 0
                && -w $runtime_dir
        ),
        "ADB runtime directory is unavailable: $runtime_dir",
    );
    return 1;
}

sub _validate_home {
    my ($home, $uid) = @_;
    require_value(
        (defined($home) && !ref($home) && !!($home =~ m{\A/})),
        'HOME must be an absolute path',
    );
    require_value(
        (
            !!($home !~ /[\r\n]/)
                && index($home, '..') < 0
                && index($home, '//') < 0
        ),
        'HOME contains unsupported path syntax',
    );
    my @metadata = lstat($home);
    require_value(
        (
            @metadata
                && S_ISDIR($metadata[2])
                && $metadata[4] == $uid
                && !-l $home
        ),
        "desktop HOME is unavailable or does not belong to the current user: $home",
    );
    return 1;
}

sub _resolve_tool {
    my ($name, $required) = @_;
    my $candidates = $TOOL_CANDIDATES{$name};
    defined($candidates) or fail("unknown managed Android tool: $name");

    for my $candidate (@{$candidates}) {
        next if !-e $candidate || !-x $candidate;
        my $resolved = abs_path($candidate);
        next if !defined($resolved) || !-f $resolved || !-x $resolved;
        return $candidate;
    }

    fail("required Android Debug Bridge command is not installed: $name") if $required;
    return undef;
}

1;
