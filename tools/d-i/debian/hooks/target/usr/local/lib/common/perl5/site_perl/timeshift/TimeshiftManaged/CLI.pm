package TimeshiftManaged::CLI;

use strict;
use warnings;

use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Types::Standard qw(Str);

use TimeshiftManaged::GrubRefresh;
use TimeshiftManaged::Logger;
use TimeshiftManaged::Snapshot;

has program => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

sub _usage {
    my ($self) = @_;

    if ($self->program() eq 'timeshift-snapshot') {
        print STDERR "usage: timeshift-snapshot {daily|weekly|monthly|manual}\n";
    }
    else {
        print STDERR "usage: grub-btrfs-refresh [--wait]\n";
    }
    return;
}

sub run {
    my ($self, @argv) = @_;

    my $program = $self->program();
    if ($program ne 'timeshift-snapshot' && $program ne 'grub-btrfs-refresh') {
        print STDERR "unsupported managed Timeshift entry point\n";
        return 1;
    }

    if (@argv == 1 && $argv[0] eq '--help') {
        $self->_usage();
        return 0;
    }

    if ($program eq 'timeshift-snapshot') {
        @argv == 1 && $argv[0] =~ /\A(?:daily|weekly|monthly|manual)\z/ or do {
            $self->_usage();
            return 1;
        };
        my $snapshot = eval { TimeshiftManaged::Snapshot->from_environment($argv[0]) };
        if (!$snapshot) {
            my $error = $@ || 'invalid Timeshift snapshot configuration';
            $error =~ s/\s+\z//;
            TimeshiftManaged::Logger->new(tag => 'timeshift-snapshot')->error($error);
            return 1;
        }
        return $snapshot->run();
    }

    if (@argv > 1 || (@argv && $argv[0] ne '--wait')) {
        $self->_usage();
        return 1;
    }
    return TimeshiftManaged::GrubRefresh->new()->run(@argv);
}

1;
