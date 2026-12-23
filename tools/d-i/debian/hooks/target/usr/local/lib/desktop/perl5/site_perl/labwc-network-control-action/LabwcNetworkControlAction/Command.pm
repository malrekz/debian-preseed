package LabwcNetworkControlAction::Command;

use strict;
use warnings;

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
        or die "required network command is not installed: $name\n";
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
1;
