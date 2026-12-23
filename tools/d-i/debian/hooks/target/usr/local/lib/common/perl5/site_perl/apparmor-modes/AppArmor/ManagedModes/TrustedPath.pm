package AppArmor::ManagedModes::TrustedPath;

use strict;
use warnings;

use Exporter qw(import);
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Errno qw(EINTR);
use Fcntl qw(O_NOFOLLOW O_NONBLOCK O_RDONLY O_WRONLY);

use AppArmor::ManagedModes::CLI qw(fatal);

our @EXPORT_OK = qw(
    bounded_capture
    file_size
    read_bounded_file
    open_private_snapshot
    validate_absolute_path
    validate_real_directory
    validate_root_owned_file
);

sub validate_absolute_path {
    my ($label, $value) = @_;
    my $shown_value = defined($value) && $value ne '' ? $value : 'unset';

    defined($value) && $value =~ m{\A/} ||
        fatal("$label must be an absolute path: $shown_value");
    $value ne '/' &&
        index($value, '..') == -1 &&
        index($value, '//') == -1 &&
        $value !~ /[^A-Za-z0-9._\/\@%:+,\-]/ ||
        fatal("$label contains unsupported path syntax: $value");
}

sub validate_real_directory {
    my ($label, $path) = @_;

    my @metadata = lstat($path);
    @metadata && ($metadata[2] & 0170000) == 0040000 ||
        fatal("$label must be a real directory: $path");
}

sub validate_root_owned_file {
    my ($label, $path, $max_bytes) = @_;

    my ($owner_uid, $permissions, $size_bytes, $file_type) =
        _file_metadata($path);
    $file_type == 0100000 ||
        fatal("$label must be a regular non-symlink file: $path");
    $owner_uid == 0 ||
        fatal("$label must be owned by root: $path");
    !($permissions & 0022) ||
        fatal("$label must not be group- or world-writable: $path");
    $size_bytes <= $max_bytes ||
        fatal("$label exceeds ${max_bytes} bytes: $path");
}

sub read_bounded_file {
    my ($label, $path, $max_bytes) = @_;

    defined($max_bytes) && !ref($max_bytes) && $max_bytes =~ /\A[1-9][0-9]*\z/ ||
        fatal("invalid size limit for $label");
    sysopen my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or
        fatal("cannot read $label: $path");
    my @metadata = stat($fh);
    @metadata && ($metadata[2] & 0170000) == 0100000 ||
        fatal("$label must be a regular file: $path");
    $metadata[7] <= $max_bytes ||
        fatal("$label exceeds ${max_bytes} bytes: $path");
    binmode $fh, ':raw' or
        fatal("cannot read $label: $path");

    my $content = '';
    my $remaining = $max_bytes + 1;
    while ($remaining > 0) {
        my $buffer = '';
        my $read = sysread(
            $fh,
            $buffer,
            $remaining > 65_536 ? 65_536 : $remaining,
        );
        if (!defined($read)) {
            next if $! == EINTR;
            fatal("cannot read $label: $path");
        }
        last if $read == 0;
        $content .= $buffer;
        $remaining -= $read;
    }
    close $fh || fatal("cannot read $label: $path");

    length($content) <= $max_bytes ||
        fatal("$label exceeds ${max_bytes} bytes: $path");
    return $content;
}

# Snapshot destinations are already-created workspace files. Inspect the
# opened inode before truncating it: no FIFO waits, symlink following, or
# truncation through a hard link to an unrelated file.
sub open_private_snapshot {
    my ($path, $message) = @_;
    sysopen my $fh, $path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK
        or fatal($message);
    my @metadata = stat($fh);
    @metadata && ($metadata[2] & 0170000) == 0100000
        && $metadata[4] == $> && $metadata[3] == 1 && !($metadata[2] & 0022)
        or fatal($message);
    binmode $fh, ':raw' or fatal($message);
    truncate $fh, 0 or fatal($message);
    return $fh;
}

sub bounded_capture {
    my ($label, $source, $target, $max_bytes) = @_;
    my $content = read_bounded_file($label, $source, $max_bytes);

    my $fh = open_private_snapshot($target, "cannot write $label snapshot: $target");
    if (length($content)) {
        print {$fh} $content or
            fatal("cannot read $label: $source");
    }
    close $fh || fatal("cannot read $label: $source");
}

sub file_size {
    my ($path) = @_;
    my @metadata = lstat($path);
    @metadata && ($metadata[2] & 0170000) == 0100000 && $metadata[3] == 1 ||
        fatal("cannot inspect regular file metadata: $path");
    return $metadata[7];
}

sub _file_metadata {
    my ($path) = @_;

    my @metadata = lstat($path);
    @metadata ||
        fatal("cannot inspect file metadata: $path");
    my $mode = $metadata[2];
    return (
        $metadata[4],
        $mode & 07777,
        $metadata[7],
        $mode & 0170000,
    );
}

1;
