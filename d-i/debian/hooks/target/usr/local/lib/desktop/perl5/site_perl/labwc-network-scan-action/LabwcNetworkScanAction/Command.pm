package LabwcNetworkScanAction::Command;

use strict;
use warnings;

use Fcntl qw(O_CREAT O_EXCL O_WRONLY O_NOFOLLOW S_ISREG);
use Errno qw(EINTR ENOENT);
use POSIX qw(_exit);
use lib '__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/runtime';
use Managed::Process qw(capture_command status_from_wait);
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Types::Standard qw(Int Str);

has capture_limit_bytes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 1_048_576 },
);

has path => (
    is      => 'ro',
    isa     => Str,
    default => sub { $ENV{PATH} // '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin' },
);

sub executable {
    my ($self, $name) = @_;

    defined($name) && $name =~ /\A[A-Za-z0-9][A-Za-z0-9+._-]*\z/
        or die "invalid executable name\n";
    for my $directory (split /:/, $self->path()) {
        next if $directory !~ m{\A/};
        my $candidate = "$directory/$name";
        return $candidate if -x $candidate && !-d $candidate;
    }
    return undef;
}

sub require_executable {
    my ($self, $name) = @_;

    my $program = $self->executable($name);
    defined($program)
        or die "required network scanning command is not installed: $name\n";
    return $program;
}

sub run {
    my ($self, @argv) = @_;

    @argv && defined($argv[0]) && $argv[0] ne q{}
        or die "cannot run an empty command\n";
    system { $argv[0] } @argv;
    return status_from_wait($?);
}

sub run_or_die {
    my ($self, $label, @argv) = @_;

    my $status = $self->run(@argv);
    $status == 0
        or die "$label failed with status $status\n";
    return;
}

sub exec {
    my ($self, @argv) = @_;

    @argv && defined($argv[0]) && $argv[0] ne q{}
        or die "cannot execute an empty command\n";
    CORE::exec { $argv[0] } @argv;
    die "cannot execute $argv[0]: $!\n";
}

sub capture {
    my ($self, %args) = @_;
    my $result = capture_command(
        argv => $args{argv},
        input => $args{input},
        timeout => $args{timeout} // 120,
        limit => $self->capture_limit_bytes(),
    );
    my $status = status_from_wait($result->{status});
    $status = 125 if $status == 0 && ($result->{error} // q{}) ne q{};
    return ($status, $result->{stdout});
}
sub _capture_identity_matches {
    my ($path, $identity) = @_;
    my @named = lstat($path);
    return @named && S_ISREG($named[2]) && $named[0] == $identity->[0] &&
        $named[1] == $identity->[1] && $named[3] == 1 && $named[4] == $identity->[4];
}

sub _discard_owned_capture {
    my ($path, $identity) = @_;
    if (_capture_identity_matches($path, $identity)) {
        unlink($path) or die "cannot remove failed capture $path: $!\n";
    } else {
        my @named = lstat($path);
        return if !@named && $! == ENOENT;
        die "failed capture path changed identity; preserving $path\n";
    }
}

sub run_to_new_file {
    my ($self, $path, @argv) = @_;

    defined($path) && $path =~ m{\A/} && $path !~ /[\x00\r\n]/
        or die "capture output path must be a safe absolute path\n";
    @argv && defined($argv[0]) && $argv[0] ne q{}
        or die "cannot run an empty command\n";

    # Ownership starts only after exclusive creation. A collision must never
    # cause the caller to remove an existing capture or a replacement inode.
    sysopen my $output, $path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600
        or die "cannot create capture file $path: $!\n";
    my @identity = stat($output);
    @identity && S_ISREG($identity[2]) && $identity[3] == 1
        or die "cannot identify new capture file $path\n";
    if (!binmode($output, ':raw')) {
        my $error = "$!";
        close $output;
        _discard_owned_capture($path, \@identity);
        die "cannot set capture output mode: $error\n";
    }
    my $pid = fork();
    if (!defined $pid) {
        my $error = "$!";
        close $output;
        _discard_owned_capture($path, \@identity);
        die "cannot fork capture writer: $error\n";
    }
    if ($pid == 0) {
        open STDOUT, '>&', $output or _exit(126);
        close $output or _exit(126);
        CORE::exec { $argv[0] } @argv or _exit(127);
    }
    my $close_error = close($output) ? q{} : "$!";
    my $status;
    while (1) {
        my $waited = waitpid($pid, 0);
        if ($waited == $pid) {
            $status = status_from_wait($?);
            last;
        }
        next if $waited == -1 && $! == EINTR;
        # Completion is unknown. A still-running privileged writer may own
        # this inode: do not remove its output or report success.
        die "cannot establish capture writer completion; preserving $path: $!\n";
    }
    if ($status != 0 || length($close_error)) {
        _discard_owned_capture($path, \@identity);
        die "cannot close capture output: $close_error\n" if length($close_error);
        return $status;
    }
    _capture_identity_matches($path, \@identity)
        or die "completed capture path changed identity; preserving $path\n";
    return 0;
}

1;
