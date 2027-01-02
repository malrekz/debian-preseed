package TimeshiftManaged::Logger;

use strict;
use warnings;

use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Sys::Syslog qw(:standard :macros);
use Types::Standard qw(Str);

has tag => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

sub log {
    my ($self, $level, $message) = @_;

    my %priority = (
        debug   => LOG_DEBUG,
        info    => LOG_INFO,
        warning => LOG_WARNING,
        error   => LOG_ERR,
    );
    $level = defined($level) && exists $priority{$level} ? $level : 'error';
    $message = q{} if !defined $message;
    $message = "$message";
    $message =~ s/[\r\n]+/ /g;
    $message =~ s/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/?/g;
    $message = substr($message, 0, 2048);

    # Logging is best effort. Preserve a caller's exception and close an
    # opened syslog handle even if the actual delivery fails. When running
    # under systemd (JOURNAL_STREAM set), avoid duplicating the same record
    # via both STDERR capture and syslog once syslog delivery succeeds.
    my $delivered = 0;
    {
        local $@;
        my $opened = eval {
            openlog($self->tag(), 'pid,nowait', LOG_DAEMON);
            1;
        };
        if ($opened) {
            $delivered = eval { syslog($priority{$level}, '%s', $message); 1; } ? 1 : 0;
            eval { closelog(); 1; };
        }
    }
    print STDERR "$level: $message\n"
        if $level ne 'debug' && (!defined($ENV{JOURNAL_STREAM}) || !$delivered);
    return;
}

sub debug {
    my ($self, $message) = @_;
    return $self->log('debug', $message);
}

sub info {
    my ($self, $message) = @_;
    return $self->log('info', $message);
}

sub warning {
    my ($self, $message) = @_;
    return $self->log('warning', $message);
}

sub error {
    my ($self, $message) = @_;
    return $self->log('error', $message);
}

1;
