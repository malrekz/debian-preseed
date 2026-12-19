package APTRepoLocal::Servicing::State;

use strict;
use warnings;

use Moo;
use MooX::StrictConstructor;
use MooX::Types::MooseLike::Base qw(Str);

use Fcntl qw(:DEFAULT :flock F_SETFD FD_CLOEXEC O_CREAT O_NOFOLLOW O_RDWR);
use File::Copy qw(copy);
use File::Path qw(remove_tree);
use File::Spec;
use File::Temp qw(tempdir);
use APTRepoLocal::Servicing::Atomic;

has root => (is => 'ro', isa => Str, default => sub { '__INSTALLER_PATH_DIR_VAR_LIB_SOFTWARE__' });

use constant WORK_DIRECTORY     => '__INSTALLER_PATH_DIR_TMP__';
use constant WORK_PREFIX        => 'apt-repo-local-software-update.';
use constant WORK_RANDOM_LENGTH => 6;

sub event_dir { return $_[0]->root() . '/events'; }
sub deb_dir   { return $_[0]->root() . '/repo'; }
sub inbox_dir { return $_[0]->root() . '/inbox'; }
sub artifact_dir { return $_[0]->root() . '/artifacts'; }
sub state_dir { return $_[0]->root() . '/state'; }
sub lock_path { return $_[0]->root() . '/.update-owner/update.lock'; }

sub prepare {
    my ($self) = @_;
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->root(), 0755);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->event_dir(), 0755);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->deb_dir(), 0755);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->inbox_dir(), 0700);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->artifact_dir(), 0755);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->state_dir(), 0755);
    return 1;
}

sub _identifier {
    my ($self, $label, $value) = @_;
    defined $value && $value =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/
        or die "$label is invalid\n";
    return $value;
}

sub artifact_directory {
    my ($self, $application) = @_;
    $self->_identifier('artifact application', $application);
    my $directory = File::Spec->catdir($self->artifact_dir(), $application);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($directory, 0755);
    return $directory;
}

sub artifact_path {
    my ($self, $application, $name) = @_;
    my $directory = $self->artifact_directory($application);
    return APTRepoLocal::Servicing::Atomic->assert_child($directory, $name);
}

sub retain_artifact {
    my ($self, $application, $source, $name) = @_;
    APTRepoLocal::Servicing::Atomic->assert_absolute_path('artifact source', $source);
    -f $source && !-l $source
        or die "verified artifact is not a regular file: $source\n";

    my $destination = $self->artifact_path($application, $name);
    if (-e $destination || -l $destination) {
        -f $destination && !-l $destination
            or die "retained artifact is not a regular file: $destination\n";
        my @st = lstat $destination;
        $st[4] == 0 && !($st[2] & 0022)
            or die "retained artifact is unsafe: $destination\n";
        return ($destination, 0);
    }

    my $temporary = "$destination.tmp.$$";
    copy($source, $temporary)
        or die "failed to retain verified artifact: $!\n";
    chmod 0644, $temporary
        or die "failed to set retained artifact mode: $!\n";
    rename $temporary, $destination
        or die "failed to publish retained artifact: $!\n";
    return ($destination, 1);
}

sub state_path {
    my ($self, $name) = @_;
    $self->_identifier('state file name', $name);
    return APTRepoLocal::Servicing::Atomic->assert_child($self->state_dir(), $name);
}

sub read_state {
    my ($self, $name, $limit) = @_;
    $limit //= 4096;
    $limit =~ /\A[0-9]+\z/ && $limit > 0 && $limit <= 1_048_576
        or die "state file read limit is invalid\n";
    my $path = $self->state_path($name);
    return undef if !-e $path && !-l $path;
    -f $path && !-l $path
        or die "state file is not a regular file: $path\n";
    my @st = lstat $path;
    $st[4] == 0 && !($st[2] & 0022)
        or die "state file is unsafe: $path\n";
    return APTRepoLocal::Servicing::Atomic->read_limited($path, $limit);
}

sub write_state {
    my ($self, $name, $text) = @_;
    defined $text && length($text) <= 1_048_576
        or die "state file payload is invalid\n";
    return APTRepoLocal::Servicing::Atomic->write_text(
        $self->state_path($name),
        $text,
        0644,
    );
}

sub delete_state {
    my ($self, $name) = @_;
    my $path = $self->state_path($name);
    return 1 if !-e $path && !-l $path;
    -f $path && !-l $path
        or die "state file is not removable: $path\n";
    unlink $path
        or die "failed to remove state file: $!\n";
    return 1;
}

sub lock {
    my ($self) = @_;
    my $path = $self->lock_path();
    APTRepoLocal::Servicing::Atomic->assert_absolute_path('managed updater lock', $path);
    APTRepoLocal::Servicing::Atomic->ensure_root_directory($self->root(), 0755);
    my $directory = $self->root() . '/.update-owner';
    if (!-e $directory && !-l $directory) {
        mkdir $directory, 0700 or $!{EEXIST} or die "cannot reserve private updater lock directory: $!\n";
    }
    my @directory = lstat $directory;
    @directory && -d _ && !-l _ && $directory[4] == 0 && ($directory[2] & 0077) == 0
        or die "unsafe private updater lock directory\n";
    sysopen my $fh, $path, O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_RDWR, 0600
        or die "failed to open updater lock: $!\n";
    my @opened = stat $fh;
    @opened && -f _ && $opened[4] == 0 && $opened[3] == 1 && ($opened[2] & 0077) == 0
        or die "unsafe updater lock inode\n";
    fcntl($fh, F_SETFD, FD_CLOEXEC) or die "failed to protect updater lock: $!\n";
    while (!flock($fh, LOCK_EX | LOCK_NB)) {
        next if $!{EINTR};
        return undef if $!{EAGAIN} || $!{EWOULDBLOCK};
        die "failed to acquire updater lock: $!\n";
    }
    return $fh;
}

sub _assert_work_dir_path {
    my ($self, $path) = @_;
    APTRepoLocal::Servicing::Atomic->assert_absolute_path('updater workspace', $path);
    my $prefix = WORK_DIRECTORY . '/' . WORK_PREFIX;
    my $suffix = index($path, $prefix) == 0
        ? substr($path, length($prefix))
        : q{};
    length($suffix) == WORK_RANDOM_LENGTH
        && $suffix =~ /\A[A-Za-z0-9_]+\z/
        or die "refusing to remove an unexpected updater workspace\n";
    return $path;
}

sub work_dir {
    my ($self) = @_;
    my $path = tempdir(
        WORK_PREFIX . ('X' x WORK_RANDOM_LENGTH),
        DIR     => WORK_DIRECTORY,
        CLEANUP => 0,
    );
    $self->_assert_work_dir_path($path);
    -d $path && !-l $path
        or die "updater workspace is not a directory\n";
    my @st = lstat $path
        or die "failed to stat updater workspace: $!\n";
    $st[4] == $>
        or die "updater workspace is not owned by the updater\n";
    chmod 0700, $path or die "failed to set updater workspace mode: $!\n";
    return $path;
}

sub cleanup_work_dir {
    my ($self, $path) = @_;
    $self->_assert_work_dir_path($path);
    return 1 if !-e $path && !-l $path;
    -d $path && !-l $path
        or die "refusing to remove an unsafe updater workspace\n";
    my @st = lstat $path
        or die "failed to stat updater workspace: $!\n";
    $st[4] == $> && ($st[2] & 07777) == 0700
        or die "refusing to remove an unsafe updater workspace\n";
    remove_tree($path, { safe => 1, error => \my $errors });
    @{$errors} and die "failed to clean updater workspace\n";
    return 1;
}

1;
