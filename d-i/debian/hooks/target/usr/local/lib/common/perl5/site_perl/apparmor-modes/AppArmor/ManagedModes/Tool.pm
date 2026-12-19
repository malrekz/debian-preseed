package AppArmor::ManagedModes::Tool;

use strict;
use warnings;

use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use AppArmor::ManagedModes::CLI qw(fatal);
use AppArmor::ManagedModes::TrustedPath qw(open_private_snapshot);
use Errno qw(EINTR);
use lib '__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/runtime';
use Managed::Process qw(capture_command);

use constant TOOL_CAPTURE_TIMEOUT => 120;
use constant TOOL_HELP_TIMEOUT => 15;
use constant OTHER_STREAM_LIMIT => 1_048_576;

has force_arguments => (
    is      => 'ro',
    default => sub { {} },
);

sub require_executable {
    my ($self, $label, $path) = @_;
    -x $path || fatal("$label is missing: $path");
    return $path;
}

sub force_argument {
    my ($self, $tool_name, $tool_path) = @_;

    if (exists $self->force_arguments()->{$tool_name}) {
        return $self->force_arguments()->{$tool_name};
    }
    if ($tool_name ne 'aa-enforce' && $tool_name ne 'aa-complain') {
        fatal("unsupported AppArmor mode tool: $tool_name");
    }

    my $supports_force = $self->_output_contains(
        '--force',
        $tool_path,
        '--help',
    );
    $self->force_arguments()->{$tool_name} = $supports_force ? '--force' : '';
    return $self->force_arguments()->{$tool_name};
}

sub run_or_exit {
    my ($self, @command) = @_;
    my $status = system { $command[0] } @command;
    _exit_for_status($status) if $status != 0;
}

sub run_with_stderr_file_limited {
    my ($self, $stderr_path, $max_bytes, $overflow_message, @command) = @_;

    return _run_to_file_limited(
        'stderr',
        $stderr_path,
        $max_bytes,
        $overflow_message,
        @command,
    );
}

sub run_stdout_to_file_limited_or_exit {
    my ($self, $stdout_path, $max_bytes, $overflow_message, @command) = @_;

    my $status = _run_to_file_limited(
        'stdout',
        $stdout_path,
        $max_bytes,
        $overflow_message,
        @command,
    );
    _exit_for_status($status) if $status != 0;
}

# These are noninteractive tool probes. Use the same monotonic deadline,
# output bounds and process-group reaping as the rest of the managed runtime.
# Do not leave a parser running if a snapshot cannot be written.
sub _output_contains {
    my ($self, $needle, @command) = @_;
    my $result = eval {
        capture_command(argv => \@command, timeout => TOOL_HELP_TIMEOUT, limit => 65_536);
    };
    defined($result) && $result->{status} == 0
        or fatal('AppArmor tool help probe failed or exceeded its bounds');
    return index($result->{stdout}, $needle) >= 0
        || index($result->{stderr}, $needle) >= 0;
}

sub _run_to_file_limited {
    my ($stream, $output_path, $max_bytes, $overflow_message, @command) = @_;

    defined($max_bytes) && !ref($max_bytes) && $max_bytes =~ /\A[0-9]+\z/
        && $max_bytes <= 16_777_216 - OTHER_STREAM_LIMIT
        or fatal('invalid AppArmor tool output limit');
    my $redirect_label = $stream eq 'stderr' ? 'stderr' : 'output';
    my $output_fh = open_private_snapshot(
        $output_path, "cannot redirect AppArmor tool $redirect_label: $output_path");

    # Keep the existing per-stream snapshot bound, with a separate bounded
    # allowance for the diagnostic stream which previously went to the caller.
    # Both pipes are drained together; output is published only after reaping.
    my $result = eval {
        capture_command(
            argv => \@command,
            timeout => TOOL_CAPTURE_TIMEOUT,
            limit => $max_bytes + OTHER_STREAM_LIMIT,
        );
    };
    if (!defined($result)) {
        my $error = $@;
        close $output_fh;
        fatal($overflow_message) if $error =~ /\Asubprocess output exceeds /;
        fatal('AppArmor tool capture failed: ' . $error);
    }
    if ($result->{error} eq 'timeout') {
        close $output_fh;
        fatal('AppArmor tool timed out; loaded policy must be reconciled');
    }
    if (length($result->{$stream}) > $max_bytes) {
        close $output_fh;
        fatal($overflow_message);
    }
    _write_all($output_fh, $result->{$stream});
    close $output_fh or
        fatal("cannot redirect AppArmor tool $redirect_label: $output_path");
    my $other = $stream eq 'stderr' ? 'stdout' : 'stderr';
    if (length($result->{$other})) {
        my $fh = $other eq 'stdout' ? \*STDOUT : \*STDERR;
        print {$fh} $result->{$other} or fatal('cannot forward AppArmor tool output');
    }
    return $result->{status};
}

sub _write_all {
    my ($fh, $buffer) = @_;
    my $offset = 0;
    my $length = length($buffer);

    while ($offset < $length) {
        my $written = syswrite($fh, $buffer, $length - $offset, $offset);
        next if !defined($written) && $! == EINTR;
        defined($written) && $written > 0 ||
            fatal('cannot write AppArmor tool output');
        $offset += $written;
    }
}

sub _exit_for_status {
    my ($status) = @_;

    # Transaction callers must recover before converting the raw wait status.
    die "AppArmor tool failed raw_wait_status=$status\n"
        if $AppArmor::ManagedModes::CLI::THROW_FAILURE;
    exit 1 if !defined($status) || $status == -1;
    my $signal = $status & 127;
    exit(128 + $signal) if $signal;
    exit($status >> 8);
}

1;
