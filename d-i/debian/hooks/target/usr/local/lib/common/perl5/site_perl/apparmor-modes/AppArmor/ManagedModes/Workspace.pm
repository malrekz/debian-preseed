package AppArmor::ManagedModes::Workspace;

use strict;
use warnings;

use File::Basename qw(dirname);
use File::Path qw(remove_tree);
use File::Temp ();
use Fcntl qw(O_CREAT O_DIRECTORY O_EXCL O_NOFOLLOW O_NONBLOCK O_RDONLY O_WRONLY);
use Errno qw(EINTR);
use IO::Handle;
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;

use AppArmor::ManagedModes::CLI qw(fatal);
use AppArmor::ManagedModes::Config qw(limits);
use AppArmor::ManagedModes::TrustedPath qw(open_private_snapshot);

has tmp_root => (
    is      => 'ro',
    default => sub {
        my $tmp_root = defined($ENV{TMPDIR}) && $ENV{TMPDIR} ne ''
            ? $ENV{TMPDIR}
            : '__INSTALLER_PATH_DIR_TMP__';
        _validate_temp_root($tmp_root);
        return $tmp_root;
    },
);
has directories => ( is => 'ro', default => sub { {} } );
has files       => ( is => 'ro', default => sub { {} } );

sub tempfile {
    my ($self, $label, $failure_message) = @_;
    $failure_message ||= "cannot create $label snapshot";
    my ($fh, $path) = eval {
        File::Temp::tempfile(
            "$label.XXXXXX",
            DIR    => $self->tmp_root(),
            UNLINK => 0,
        );
    };
    defined($fh) || fatal($failure_message);
    $self->files()->{$path} = 1;
    binmode $fh, ':raw' or
        fatal($failure_message);
    return ($fh, $path);
}

sub tempdir {
    my ($self, $label, $failure_message, $parent) = @_;
    $failure_message ||= "cannot create $label workspace";
    my $path = eval {
        File::Temp::tempdir(
            "$label.XXXXXX",
            DIR     => $parent // $self->tmp_root(),
            CLEANUP => 0,
        );
    };
    defined($path) || fatal($failure_message);
    $self->directories()->{$path} = 1;
    return $path;
}

sub copy_file {
    my ($self, $source, $target, $message) = @_;

    sysopen my $source_fh, $source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or
        fatal($message);
    my @source_metadata = stat($source_fh);
    @source_metadata && ($source_metadata[2] & 0170000) == 0100000
        && $source_metadata[4] == $> && !($source_metadata[2] & 0022)
        && $source_metadata[7] <= limits()->{max_profile_bytes}
        or fatal($message);
    binmode $source_fh, ':raw' or
        fatal($message);
    sysopen my $target_fh,
        $target,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
        0600 or
        fatal($message);
    $self->files()->{$target} = 1;
    binmode $target_fh, ':raw' or
        fatal($message);

    _copy_stream($source_fh, $target_fh, $message);
    close $source_fh || fatal($message);
    close $target_fh || fatal($message);
    chmod 0644, $target or fatal($message);
    delete $self->files()->{$target};
}

sub publish_file {
    my ($self, $source, $target, $message) = @_;
    my ($target_fh, $temporary_path) = eval {
        File::Temp::tempfile(
            '.apparmor-modes.XXXXXX',
            DIR    => dirname($target),
            UNLINK => 0,
        );
    };
    defined($target_fh) || fatal($message);
    $self->files()->{$temporary_path} = 1;
    binmode $target_fh, ':raw' or fatal($message);

    sysopen my $source_fh, $source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or
        fatal($message);
    my @source_metadata = stat($source_fh);
    @source_metadata && ($source_metadata[2] & 0170000) == 0100000
        && $source_metadata[4] == $> && !($source_metadata[2] & 0022)
        && $source_metadata[7] <= limits()->{max_profile_bytes}
        or fatal($message);
    binmode $source_fh, ':raw' or
        fatal($message);
    _copy_stream($source_fh, $target_fh, $message);
    close $source_fh || fatal($message);
    chmod 0644, $temporary_path or fatal($message);
    $target_fh->sync() or fatal($message);
    close $target_fh || fatal($message);
    rename $temporary_path, $target or fatal($message);
    delete $self->files()->{$temporary_path};
    $self->sync_directory(dirname($target));
}

sub sync_directory {
    my ($self, $path) = @_;
    sysopen my $fh, $path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW
        or fatal("cannot open AppArmor directory: $path");
    $fh->sync() or fatal("cannot synchronize AppArmor directory: $path");
    close $fh or fatal("cannot close AppArmor directory: $path");
}

sub retain_dir {
    my ($self, $path) = @_;
    delete $self->directories()->{$path};
}

sub truncate_file {
    my ($self, $path) = @_;

    my $fh = open_private_snapshot($path, "cannot create AppArmor profile name snapshot: $path");
    close $fh ||
        fatal("cannot create AppArmor profile name snapshot: $path");
}

sub track_file {
    my ($self, $path) = @_;
    $self->files()->{$path} = 1;
}

sub forget_file {
    my ($self, $path) = @_;
    delete $self->files()->{$path};
}

sub remove_file {
    my ($self, $path) = @_;

    if (-e $path || -l $path) {
        unlink $path or
            fatal("cannot remove managed temporary file: $path");
    }
    delete $self->files()->{$path};
}

sub remove_dir {
    my ($self, $path) = @_;

    _remove_directory($path) ||
        fatal("cannot remove managed temporary directory: $path");
    delete $self->directories()->{$path};
}

sub cleanup {
    my ($self) = @_;
    my $success = 1;

    for my $path (sort { length($b) <=> length($a) } keys %{ $self->directories() }) {
        _remove_directory($path) || ($success = 0);
    }
    for my $path (keys %{ $self->files() }) {
        if (-e $path || -l $path) {
            unlink $path or ($success = 0);
        }
    }
    %{ $self->directories() } = ();
    %{ $self->files() } = ();
    return $success;
}

sub _copy_stream {
    my ($source_fh, $target_fh, $message) = @_;

    my $total = 0;
    my $maximum = limits()->{max_profile_bytes};
    while (1) {
        my $buffer = '';
        my $read = sysread($source_fh, $buffer, 65_536);
        next if !defined($read) && $! == EINTR;
        defined($read) || fatal($message);
        last if $read == 0;
        $total += $read;
        $total <= $maximum or fatal($message);

        my $offset = 0;
        while ($offset < $read) {
            my $written = syswrite($target_fh, $buffer, $read - $offset, $offset);
            next if !defined($written) && $! == EINTR;
            defined($written) && $written > 0 || fatal($message);
            $offset += $written;
        }
    }
}

sub _remove_directory {
    my ($path) = @_;

    return 1 if !-e $path && !-l $path;
    return 0 if !-d $path || -l $path;
    my $errors;
    remove_tree($path, { error => \$errors, safe => 1 });
    return (!defined($errors) || !@$errors) && !-e $path && !-l $path;
}

sub _validate_temp_root {
    my ($path) = @_;

    my @metadata = lstat($path);
    @metadata ||
        fatal("temporary directory is unavailable: $path");
    my $mode = $metadata[2];
    ($mode & 0170000) == 0040000 && !-l $path ||
        fatal("temporary directory must be a real directory: $path");
    if ($> == 0) {
        $metadata[4] == 0 ||
            fatal("temporary directory must be owned by root: $path");
    }
    if ($mode & 0022) {
        $mode & 01000 ||
            fatal("writable temporary directory must have the sticky bit: $path");
    }
}

1;
