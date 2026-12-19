package Managed::Process;

use strict;
use warnings;

use Errno qw(EAGAIN EWOULDBLOCK EINTR EPIPE ECHILD);
use Exporter qw(import);
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK F_GETFD F_SETFD FD_CLOEXEC);
use IO::Poll qw(POLLIN POLLOUT POLLERR POLLHUP POLLNVAL);
use POSIX qw(WNOHANG);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);

our @EXPORT_OK = qw(capture_command status_from_wait stop_direct_child);

# Decode only at an adapter's public exit-code boundary. The capture API keeps
# the raw wait status so callers that need signal/core information retain it.
# Share this conversion with system()/waitpid() adapters; shifting alone would
# mistake signal termination for success. Missing/failed waits are failures.
sub status_from_wait {
    my ($status) = @_;
    return 255 if !defined($status) || $status == -1;
    return 128 + ($status & 127) if $status & 127;
    return $status >> 8;
}

# Stop one unreaped direct child, never a process group or an arbitrary PID.
# The caller must disable automatic SIGCHLD reaping before fork and retain
# exclusive waitpid ownership. The initial waitpid proves that ownership
# before sending any signal. Raw status is returned on a proven reap.
sub stop_direct_child {
    my ($pid) = @_;
    defined($pid) && !ref($pid) && $pid =~ /\A[1-9][0-9]{0,9}\z/
        && $pid > 1 && $pid <= 2147483647
        or die "invalid direct child identity\n";
    my $started = clock_gettime(CLOCK_MONOTONIC);
    my ($term_sent, $kill_sent) = (0, 0);
    while (1) {
        my $waited = waitpid($pid, WNOHANG);
        return $? if $waited == $pid;
        my $now = clock_gettime(CLOCK_MONOTONIC);
        if ($waited < 0 && $! != EINTR) {
            die "direct child identity is unavailable\n";
        }
        die "direct child termination outcome unknown\n"
            if $now >= $started + 3;
        if ($waited == 0) {
            if (!$kill_sent && $now >= $started + 1) {
                kill 'KILL', $pid;
                $kill_sent = 1;
            } elsif (!$term_sent && !$kill_sent) {
                kill 'TERM', $pid;
                $term_sent = 1;
            }
        }
        # Only bounded teardown polls; healthy supervisors remain event-driven.
        my $left = $started + ($kill_sent ? 3 : 1) - $now;
        sleep($left < 0.02 ? ($left > 0 ? $left : 0.001) : 0.02);
    }
}

sub _nonblocking {
    my ($handle) = @_;
    my $flags = fcntl($handle, F_GETFL, 0);
    defined($flags) && fcntl($handle, F_SETFL, $flags | O_NONBLOCK)
        or die "cannot configure subprocess pipe: $!\n";
}

# Synchronous, shell-free capture for non-interactive, non-daemonizing commands.
# Input/output are multiplexed; an input producer cannot deadlock behind a full
# output pipe. Deadlines use a monotonic clock and also cover inherited pipes.
# A service cgroup remains the boundary for descendants that deliberately call
# setsid() or close all streams and daemonize. Do not use this API for daemons.
# Contract: result->{status} is the raw waitpid/system status, never an exit
# code. Timeout is 124 << 8; signal termination occupies the low seven bits.
# Adapters decode exactly once at their public exit-code boundary. Capture
# overflow/interruption/setup errors throw, rather than returning success.
# A child may intentionally close stdin early: preserve its raw wait status,
# but report incomplete-input if the requested bytes did not reach the pipe.
# Callers that supply input must also check result->{error} before success.
# An optional progress callback returns a bounded scalar marker. A changed
# marker renews a finite timeout, making it an inactivity deadline for
# downloads. Passing timeout => undef deliberately removes the operation
# deadline for an approved external-package transfer; byte limits, identity
# checks, caller interruption, and the bounded cleanup/reap path still apply.
# Other callers retain their original total deadline. Output alone never
# renews a deadline; the caller must observe progress in its owned artifact.
sub capture_command {
    my (%args) = @_;
    my $argv = $args{argv};
    ref($argv) eq 'ARRAY' && @{$argv}
        or die "capture requires a non-empty argv array\n";
    for (@{$argv}) {
        defined($_) && !ref($_) && !/\0/ or die "invalid subprocess argument\n";
    }
    $argv->[0] =~ m{\A/} or die "capture requires an absolute executable path\n";
    my $seconds = exists($args{timeout}) ? $args{timeout} : 120;
    my $limit = $args{limit} // 1_048_576;
    my $progress = $args{progress};
    !defined($progress) || ref($progress) eq 'CODE'
        or die "invalid subprocess progress callback\n";
    if (defined($seconds)) {
        !ref($seconds) && $seconds =~ /\A[0-9]+(?:\.[0-9]+)?\z/
            && $seconds > 0 && $seconds <= 172800
            or die "invalid subprocess deadline\n";
    }
    !ref($limit) && $limit =~ /\A[1-9][0-9]*\z/ && $limit <= 16_777_216
        or die "invalid subprocess capture limit\n";
    my $input = $args{input} // q{};
    !ref($input) or die "invalid subprocess input\n";
    if (utf8::is_utf8($input)) {
        require Encode;
        $input = Encode::encode('UTF-8', $input, Encode::FB_CROAK());
    }
    length($input) <= 16_777_216 or die "subprocess input exceeds safety limit\n";

    # Explicitly inherited handles remain close-on-exec in the parent.
    # Only the supervised child may clear that bit before its exec.
    my $inherit = $args{inherit_handles} // [];
    ref($inherit) eq 'ARRAY' && @$inherit <= 4 or die "invalid inherited handles\n";
    for my $handle (@$inherit) {
        defined(fileno($handle)) && fileno($handle) >= 3
            or die "invalid inherited descriptor\n";
    }

    pipe(my $in_r, my $in_w) or die "cannot create stdin pipe: $!\n";
    pipe(my $out_r, my $out_w) or die "cannot create stdout pipe: $!\n";
    pipe(my $err_r, my $err_w) or die "cannot create stderr pipe: $!\n";
    pipe(my $ready_r, my $ready_w) or die "cannot create readiness pipe: $!\n";
    # Configure before fork: a setup error cannot strand a child.
    _nonblocking($_) for ($in_w, $out_r, $err_r, $ready_r);
    my %previous = map { $_ => $SIG{$_} } qw(HUP INT TERM);
    my $interrupted;
    local $SIG{HUP} = sub { $interrupted //= 'HUP' };
    local $SIG{INT} = sub { $interrupted //= 'INT' };
    local $SIG{TERM} = sub { $interrupted //= 'TERM' };
    local $SIG{PIPE} = 'IGNORE';
    # A caller's auto-reaper must not recycle the owned PID during escalation.
    local $SIG{CHLD} = 'DEFAULT';
    my $pid = fork;
    defined($pid) or die "cannot fork subprocess: $!\n";
    if (!$pid) {
        $SIG{$_} = 'DEFAULT' for qw(HUP INT TERM PIPE CHLD);
        close $in_w; close $out_r; close $err_r; close $ready_r;
        setpgrp(0, 0) or POSIX::_exit(126);
        syswrite($ready_w, '1', 1) == 1 or POSIX::_exit(126);
        close $ready_w;
        open STDIN, '<&', $in_r or POSIX::_exit(126);
        open STDOUT, '>&', $out_w or POSIX::_exit(126);
        open STDERR, '>&', $err_w or POSIX::_exit(126);
        close $in_r; close $out_w; close $err_w;
        for my $handle (@$inherit) {
            my $flags = fcntl($handle, F_GETFD, 0);
            defined($flags) && fcntl($handle, F_SETFD, $flags & ~FD_CLOEXEC)
                or POSIX::_exit(126);
        }
        exec { $argv->[0] } @{$argv} or POSIX::_exit(127);
    }
    close $in_r; close $out_w; close $err_w; close $ready_w;
    # Core IO::Poll uses the native poll syscall rather than fd_set; it
    # works even if a long-running caller already owns over 1024 descriptors.
    my $poll = IO::Poll->new;
    my %channels = map { fileno($_) => $_ } ($out_r, $err_r, $ready_r);
    $poll->mask($_, POLLIN) for values %channels;
    my $input_fd = fileno($in_w);
    if (length($input)) {
        $channels{$input_fd} = $in_w;
        $poll->mask($in_w, POLLOUT);
    } else { close $in_w; }
    my $finish = sub {
        my ($fh) = @_;
        delete $channels{fileno($fh)};
        $poll->mask($fh, 0);
        close $fh;
    };
    my %kind = (fileno($out_r) => 'stdout', fileno($err_r) => 'stderr', fileno($ready_r) => 'ready');
    my %result = (stdout => q{}, stderr => q{}, error => q{});
    my ($ready, $reaped, $status, $offset, $captured) = (0, 0, 0, 0, 0);
    my $deadline = defined($seconds)
        ? clock_gettime(CLOCK_MONOTONIC) + $seconds
        : undef;
    my $progress_marker;
    my $ok = eval {
        while (1) {
            last if $interrupted;
            if ($progress) {
                my $marker = $progress->();
                defined($marker) && !ref($marker) && length($marker) <= 256
                    or die "invalid subprocess progress marker\n";
                if (!defined($progress_marker) || $marker ne $progress_marker) {
                    $progress_marker = $marker;
                    $deadline = clock_gettime(CLOCK_MONOTONIC) + $seconds
                        if defined($seconds);
                }
            }
            my $left = defined($deadline)
                ? $deadline - clock_gettime(CLOCK_MONOTONIC)
                : undef;
            if (defined($left) && $left <= 0) {
                $result{error} = 'timeout';
                last;
            }
            if (!keys %channels) {
                my $waited = waitpid($pid, WNOHANG);
                if ($waited == $pid) { $status = $?; $reaped = 1; last; }
                # ECHILD means another reaper broke the ownership contract.
                # Never signal a possibly recycled PID in this situation.
                if ($waited < 0 && $! == ECHILD) { $reaped = 1; die "subprocess was reaped externally\n"; }
                die "subprocess wait failed: $!\n" if $waited < 0 && $! != EINTR;
                sleep(0.02);
                next;
            }
            $! = 0;
            # Bound the sleep even without an operation deadline. A signal
            # delivered after the flag check but before poll() must not
            # leave a cancelled caller blocked on an idle pipe indefinitely.
            # Ready descriptors still wake immediately; the idle tick also
            # provides the existing progress-marker polling cadence.
            my $wait = defined($left) && $left < 1 ? $left : 1;
            my $count_ready = $poll->poll($wait);
            if (!defined($count_ready) || $count_ready < 0) {
                next if $! == EINTR;
                die "subprocess poll failed: $!\n";
            }
            next if !$count_ready;
            my (@readable, @writable);
            for my $fd (keys %channels) {
                my $fh = $channels{$fd};
                my $events = $poll->events($fh);
                die "invalid subprocess descriptor\n" if $events & POLLNVAL;
                next unless $events;
                if ($fd == $input_fd) {
                    push @writable, $fh if $events & (POLLOUT | POLLERR | POLLHUP);
                } else {
                    push @readable, $fh if $events & (POLLIN | POLLERR | POLLHUP);
                }
            }
            for my $fh (@readable) {
                my $stream = $kind{fileno($fh)};
                my $count = sysread($fh, my $chunk, 8192);
                if (!defined $count) {
                    next if $! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK;
                    die "cannot read subprocess output: $!\n";
                }
                if (!$count) { $finish->($fh); next; }
                if ($stream eq 'ready') { $ready = 1; next; }
                $captured += $count;
                $captured <= $limit or die "subprocess output exceeds $limit bytes\n";
                $result{$stream} .= $chunk;
            }
            for my $fh (@writable) {
                my $remaining = length($input) - $offset;
                my $count = syswrite($fh, $input, $remaining > 8192 ? 8192 : $remaining, $offset);
                if (!defined $count) {
                    next if $! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK;
                    if ($! == EPIPE) { $finish->($fh); next; }
                    die "cannot write subprocess input: $!\n";
                }
                $count > 0 or die "subprocess stdin made no progress\n";
                $offset += $count;
                if ($offset == length($input)) { $finish->($fh); }
            }
        }
        1;
    };
    my $error = $@;
    if (!$reaped) {
        # The unreaped direct child pins its PID/PGID against reuse. Do not poll
        # waitpid between TERM and KILL: an exited leader can leave descendants.
        kill 'TERM', ($ready ? -$pid : $pid);
        sleep(0.2);
        kill 'KILL', -$pid;
        kill 'KILL', $pid;
        my $reap_deadline = clock_gettime(CLOCK_MONOTONIC) + 2;
        while (clock_gettime(CLOCK_MONOTONIC) < $reap_deadline) {
            my $waited = waitpid($pid, WNOHANG);
            if ($waited == $pid) { $status = $?; $reaped = 1; last; }
            last if $waited < 0 && $! != EINTR;
            sleep(0.02);
        }
        # Uninterruptible kernel I/O cannot be fixed in userspace. Report it;
        # systemd's cgroup cleanup is the final containment boundary.
        $error .= "subprocess could not be reaped after SIGKILL\n" if !$reaped;
    }
    close $_ for values %channels;
    if ($interrupted) {
        my $handler = $previous{$interrupted};
        $handler->($interrupted) if ref($handler) eq 'CODE';
        die "subprocess interrupted by $interrupted\n" . $error;
    }
    die $error if !$ok || length($error);
    $result{status} = $result{error} eq 'timeout' ? (124 << 8) : $status;
    if ($result{error} eq q{} && $offset < length($input)) {
        $result{error} = 'incomplete-input';
    }
    return \%result;
}

1;
