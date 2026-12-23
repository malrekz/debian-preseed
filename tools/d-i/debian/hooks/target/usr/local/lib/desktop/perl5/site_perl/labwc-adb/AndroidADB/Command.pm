package AndroidADB::Command;

use strict;
use warnings;

use lib '__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/runtime';
use Managed::Process qw(status_from_wait);

use Errno qw(EINTR);
use Fcntl qw(O_CREAT O_EXCL O_NOFOLLOW O_TRUNC O_WRONLY);
use IO::Select;
use IPC::Open3 qw(open3);
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use POSIX ();
use Symbol qw(gensym);
use Types::Standard qw(Int Object);

use AndroidADB::Validation qw(fail require_value);

has config => (
    is       => 'ro',
    isa      => Object,
    required => 1,
);

has capture_limit_bytes => (
    is      => 'ro',
    isa     => Int,
    default => sub { 8 * 1024 * 1024 },
);

sub run {
    my ($self, $timeout_seconds, @argv) = @_;
    return $self->run_signal('TERM', 5, $timeout_seconds, @argv);
}

sub run_with_stdin {
    my ($self, $timeout_seconds, $input, @argv) = @_;
    require_value(
        defined($input) && !ref($input) && length($input) <= 1024,
        'Android command input is invalid',
    );
    my @command = $self->_timeout_argv(
        'TERM',
        5,
        $timeout_seconds,
        @argv,
    );
    return $self->_fork_exec(\@command, stdin_data => $input);
}

sub run_signal {
    my ($self, $signal, $kill_after_seconds, $timeout_seconds, @argv) = @_;
    my @command = $self->_timeout_argv(
        $signal,
        $kill_after_seconds,
        $timeout_seconds,
        @argv,
    );
    return $self->_system_status(@command);
}

sub run_unbounded {
    my ($self, @argv) = @_;
    $self->_validate_argv(@argv);
    return $self->_system_status($self->_client_argv(@argv));
}

sub _client_argv {
    my ($self, @argv) = @_;
    my $adb = $self->config->tool('adb');
    if (defined($adb) && $argv[0] eq $adb) {
        # The client endpoint is selected in the child environment.  A Unix
        # socket under the UID-owned runtime directory is the ownership
        # boundary, so no ambient host/port selection is accepted.
        return @argv;
    }
    if (defined($adb) && grep { $_ eq $adb } @argv) {
        # Bounded commands place GNU timeout before adb.  Keep the argv
        # unchanged and apply the endpoint in _fork_exec below.
        return @argv;
    }
    return @argv;
}

sub run_quiet {
    my ($self, $timeout_seconds, @argv) = @_;
    return $self->run_quiet_signal('TERM', 5, $timeout_seconds, @argv);
}

sub run_quiet_signal {
    my ($self, $signal, $kill_after_seconds, $timeout_seconds, @argv) = @_;
    my @command = $self->_timeout_argv(
        $signal,
        $kill_after_seconds,
        $timeout_seconds,
        @argv,
    );
    return $self->_fork_exec(
        \@command,
        stdout_path => '__INSTALLER_PATH_DIR_DEV__/null',
        stderr_path => '__INSTALLER_PATH_DIR_DEV__/null',
    );
}

sub capture {
    my ($self, $timeout_seconds, @argv) = @_;
    return $self->capture_signal('TERM', 5, $timeout_seconds, @argv);
}

sub capture_signal {
    my ($self, $signal, $kill_after_seconds, $timeout_seconds, @argv) = @_;
    my @command = $self->_timeout_argv(
        $signal,
        $kill_after_seconds,
        $timeout_seconds,
        @argv,
    );
    return $self->_capture(@command);
}

sub run_to_file {
    my ($self, $timeout_seconds, $stdout_path, $stderr_path, @argv) = @_;
    return $self->run_to_file_signal(
        'TERM',
        5,
        $timeout_seconds,
        $stdout_path,
        $stderr_path,
        @argv,
    );
}

sub run_to_file_signal {
    my (
        $self,
        $signal,
        $kill_after_seconds,
        $timeout_seconds,
        $stdout_path,
        $stderr_path,
        @argv,
    ) = @_;
    my @command = $self->_timeout_argv(
        $signal,
        $kill_after_seconds,
        $timeout_seconds,
        @argv,
    );
    return $self->_fork_exec(
        \@command,
        stdout_path => $stdout_path,
        stderr_path => $stderr_path,
        exclusive   => 1,
    );
}

sub _timeout_argv {
    my ($self, $signal, $kill_after_seconds, $timeout_seconds, @argv) = @_;
    require_value(
        (
            defined($timeout_seconds)
                && !!($timeout_seconds =~ /\A[1-9][0-9]*\z/)
        ),
        'Android command timeout must be a positive integer',
    );
    require_value(
        (
            defined($kill_after_seconds)
                && !!($kill_after_seconds =~ /\A[1-9][0-9]*\z/)
        ),
        'Android command kill-after timeout must be a positive integer',
    );
    require_value(
        (defined($signal) && !!($signal =~ /\A(?:TERM|INT)\z/)),
        'Android command timeout signal is invalid',
    );
    $self->_validate_argv(@argv);
    return (
        $self->config->require_tool('timeout'),
        "--signal=$signal",
        "--kill-after=${kill_after_seconds}s",
        "${timeout_seconds}s",
        $self->_client_argv(@argv),
    );
}

sub _validate_argv {
    my ($self, @argv) = @_;
    require_value(@argv > 0, 'Android command is missing');
    require_value(
        (defined($argv[0]) && !ref($argv[0]) && !!($argv[0] =~ m{\A/})),
        'Android command executable must be an absolute path',
    );
    for my $argument (@argv) {
        require_value(
            (defined($argument) && !ref($argument) && !!($argument !~ /\0/)),
            'Android command contains an invalid argument',
        );
    }
    return 1;
}

sub _system_status {
    my ($self, @argv) = @_;
    $self->_validate_argv(@argv);
    return $self->_fork_exec(\@argv);
}

# A bounded, shell-free subprocess with its own process group. Pipes are plain
# pipe/fork handles: closing them cannot unexpectedly waitpid like open '-|'.
# Capture limits and wall-clock limits also cover descendants retaining pipes.
sub run_command {
    my ($seconds, $limit, @argv) = @_;
    defined($seconds) && !ref($seconds) && $seconds =~ /\A[0-9]+(?:\.[0-9]+)?\z/
        && $seconds > 0 && $seconds <= 172800
        or die "invalid subprocess deadline\n";
    return Managed::Process::capture_command(
        argv => \@argv, timeout => $seconds, limit => $limit,
    );
}

sub _capture {
    my ($self, @argv) = @_;
    $self->_validate_argv(@argv);
    # _capture receives the GNU timeout command constructed above. The outer
    # deadline also bounds pipes retained after timeout's immediate child exits.
    my ($seconds) = $argv[3] =~ /\A([1-9][0-9]*)s\z/;
    my ($grace) = $argv[2] =~ /\A--kill-after=([1-9][0-9]*)s\z/;
    defined($seconds) && defined($grace) or fail('invalid bounded capture invocation');
    my $is_adb = grep { $_ eq $self->config->tool('adb') } @argv;
    my $result;
    if ($is_adb) {
        local $ENV{ADB_SERVER_SOCKET} = $self->config->adb_server_endpoint;
        delete @ENV{qw(ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT ANDROID_SERIAL ADB_TRACE ADB_VENDOR_KEYS ANDROID_HOME ANDROID_SDK_ROOT ADB_MDNS_AUTO_CONNECT)};
        $result = run_command($seconds + $grace + 2, $self->capture_limit_bytes, @argv);
    }
    else {
        $result = run_command($seconds + $grace + 2, $self->capture_limit_bytes, @argv);
    }
    $result->{status} = status_from_wait($result->{status});
    return $result;
}

sub _fork_exec {
    my ($self, $argv, %options) = @_;
    $self->_validate_argv(@{$argv});
    require Time::HiRes;
    # GNU timeout creates its own group. Establish it before exec so a signal
    # during startup cannot leave a bounded command or its children behind.
    # Interactive, explicitly unbounded ADB shells retain the foreground
    # terminal group; putting those in a background group causes SIGTTIN.
    my $group = @{$argv} >= 4 && $argv->[1] =~ /\A--signal=(?:TERM|INT)\z/;
    my $deadline;
    if ($group) {
        my ($seconds) = $argv->[3] =~ /\A([1-9][0-9]*)s\z/;
        my ($grace) = $argv->[2] =~ /\A--kill-after=([1-9][0-9]*)s\z/;
        defined($seconds) && defined($grace) or fail('invalid bounded Android invocation');
        $deadline = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC())
            + $seconds + $grace + 2;
    }
    my $interrupted;
    my %previous = map { $_ => $SIG{$_} } qw(HUP INT TERM);
    local $SIG{HUP} = sub { $interrupted //= 'HUP' };
    local $SIG{INT} = sub { $interrupted //= 'INT' };
    local $SIG{TERM} = sub { $interrupted //= 'TERM' };
    local $SIG{CHLD} = 'DEFAULT';
    my ($stdin_read, $stdin_write);
    if (exists($options{stdin_data})) {
        pipe($stdin_read, $stdin_write)
            or fail("unable to prepare Android command input: $!");
    }
    my $pid = fork();
    if (!defined($pid)) {
        close $stdin_read if defined($stdin_read);
        close $stdin_write if defined($stdin_write);
        fail("unable to fork Android command: $!");
    }
    if (!$pid) {
        close $stdin_write if defined($stdin_write);
        if (defined($stdin_read)) {
            open STDIN, '<&', $stdin_read or POSIX::_exit(127);
            close $stdin_read;
        }
        $SIG{$_} = 'DEFAULT' for qw(HUP INT TERM PIPE);
        setpgrp(0, 0) or POSIX::_exit(126) if $group;
        if (grep { $_ eq $self->config->tool('adb') } @{$argv}) {
            $ENV{ADB_SERVER_SOCKET} = $self->config->adb_server_endpoint;
            delete @ENV{qw(ANDROID_ADB_SERVER_PORT ADB_SERVER_PORT ANDROID_SERIAL ADB_TRACE ADB_VENDOR_KEYS ANDROID_HOME ANDROID_SDK_ROOT ADB_MDNS_AUTO_CONNECT)};
        }
        _redirect_handle('STDOUT', $options{stdout_path}, $options{exclusive} // 0);
        _redirect_handle('STDERR', $options{stderr_path}, $options{exclusive} // 0);
        exec { $argv->[0] } @{$argv} or POSIX::_exit(127);
    }
    close $stdin_read if defined($stdin_read);
    # A buffered print can succeed even when its final close encounters EPIPE.
    # Record either failure and enter the same owned-child cleanup path.
    my $input_error = defined($stdin_write)
        ? _write_stdin($stdin_write, $options{stdin_data}) : undef;
    my $status;
    while (1) {
        # Never reap before escalation: a reaped PID may already be reused.
        my $expired = defined($deadline)
            && Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) >= $deadline;
        if ($interrupted || $expired || defined($input_error)) {
            my $stop_signal = $interrupted // 'TERM';
            kill $stop_signal, ($group ? -$pid : $pid);
            kill $stop_signal, $pid;
            Time::HiRes::sleep(0.2);
            kill 'KILL', -$pid if $group;
            kill 'KILL', $pid;
            my $cleanup_deadline = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 2;
            my $reaped = 0;
            while (Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) < $cleanup_deadline) {
                my $waited = waitpid($pid, POSIX::WNOHANG());
                if ($waited == $pid) { $reaped = 1; last; }
                next if $waited < 0 && $! == EINTR;
                last if $waited < 0;
                Time::HiRes::sleep(0.02);
            }
            $reaped or fail('Android command cleanup outcome unknown; owning service and output must be retained');
            if ($interrupted) {
                my $handler = $previous{$interrupted};
                $handler->($interrupted) if ref($handler) eq 'CODE';
                return 128 + ({HUP => 1, INT => 2, TERM => 15}->{$interrupted});
            }
            fail($input_error) if defined($input_error);
            return 124;
        }
        my $waited = waitpid($pid, POSIX::WNOHANG());
        if ($waited == $pid) { $status = $?; last; }
        fail("unable to wait for Android command: $!") if $waited < 0 && $! != EINTR;
        Time::HiRes::sleep(0.05);
    }
    return status_from_wait($status);
}

# Do not let SIGPIPE kill the supervisor during either print or close.
# The caller owns cleanup/reaping, including when input delivery fails.
sub _write_stdin {
    my ($handle, $input) = @_;
    local $SIG{PIPE} = 'IGNORE';
    my $error;
    print {$handle} $input or $error = "unable to write Android command input: $!";
    close $handle or $error //= "unable to close Android command input: $!";
    return $error;
}

sub _redirect_handle {
    my ($name, $path, $exclusive) = @_;
    return if !defined($path);

    my $flags = O_WRONLY;
    if ($path eq '__INSTALLER_PATH_DIR_DEV__/null') {
        open my $null, '>', '__INSTALLER_PATH_DIR_DEV__/null'
            or POSIX::_exit(127);
        if ($name eq 'STDOUT') {
            open STDOUT, '>&', $null
                or POSIX::_exit(127);
        }
        else {
            open STDERR, '>&', $null
                or POSIX::_exit(127);
        }
        return;
    }

    $flags |= O_CREAT;
    $flags |= $exclusive ? O_EXCL : O_TRUNC;
    $flags |= O_NOFOLLOW if O_NOFOLLOW;
    sysopen my $file, $path, $flags, 0600
        or POSIX::_exit(127);
    if ($name eq 'STDOUT') {
        open STDOUT, '>&', $file
            or POSIX::_exit(127);
    }
    else {
        open STDERR, '>&', $file
            or POSIX::_exit(127);
    }
}

1;
