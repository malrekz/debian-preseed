package TimeshiftManaged::Retention;

use strict;
use warnings;

use Errno qw(EINTR);
use Fcntl qw(O_NOFOLLOW O_NONBLOCK O_RDONLY S_ISDIR S_ISREG);
use JSON::PP qw(decode_json);
use Moo;
use MooX::StrictConstructor;
use MooX::TypeTiny;
use Types::Standard qw(Int Str);

use TimeshiftManaged::Logger;

has binary => (
    is       => 'ro',
    isa      => Str,
    required => 1,
);

has config_file => (
    is      => 'ro',
    isa     => Str,
    default => sub { '__INSTALLER_PATH_FILE_TIMESHIFT_CONFIG__' },
);

has manual_limit => (
    is      => 'ro',
    isa     => Int,
    default => sub { 2 },
);

has command => (
    is      => 'ro',
    required => 1,
);

has logger => (
    is      => 'ro',
    required => 1,
);

sub _read_json {
    my ($self) = @_;

    sysopen my $fh, $self->config_file(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK
        or die "cannot read Timeshift configuration: $!\n";
    my @stat = stat $fh;
    @stat && -f _ && $stat[4] == $> && !($stat[2] & 0022)
        or die "Timeshift configuration is not a trusted regular file\n";
    $stat[7] <= 65_536 or die "Timeshift configuration is too large\n";
    my $content = q{};
    while (1) {
        my $count = sysread($fh, my $chunk, 8192);
        if (!defined $count) {
            next if $! == EINTR;
            die "cannot read Timeshift configuration: $!\n";
        }
        last if !$count;
        $content .= $chunk;
        length($content) <= 65_536 or die "Timeshift configuration is too large\n";
    }
    close $fh or die "cannot close Timeshift configuration: $!\n";
    my $data = eval { decode_json($content) };
    $data && ref($data) eq 'HASH'
        or die "Timeshift configuration is not valid JSON\n";
    return $data;
}

sub _count {
    my ($self, $data, $name) = @_;

    my $value = $data->{$name};
    defined($value) && !ref($value) && $value =~ /\A[0-9]+\z/ && $value <= 100
        or die "Timeshift $name is invalid\n";
    return int($value);
}

sub _discover {
    my ($self) = @_;

    my ($status, $output) = $self->command()->capture(
        argv => [ $self->binary(), '--list', '--scripted', '--btrfs' ],
        timeout => 60,
    );
    if ($status != 0) {
        $self->logger()->warning('Timeshift snapshot listing was unavailable; retention was deferred');
        return ();
    }
    length($output) <= 1_048_576 && $output !~ /[^\x01-\x7f]/
        or die "unsupported Timeshift native listing input\n";
    my $parser = _native_parser() or die "required Timeshift native listing ABI unavailable\n";
    my $raw = $parser->call($output, length($output));
    defined($raw) && length($raw) <= 8 * 1024 * 1024
        or die "invalid or ambiguous duplicate Timeshift native listing response\n";
    my $rows = eval { decode_json($raw) };
    _valid_native_listing($rows) or die "invalid Timeshift native listing response\n";
    return @{$rows};
}

sub _reference_listing {
    my ($output) = @_;
    my @records;
    my %listed;
    for my $line (split /\n/, $output) {
        $line =~ s/\r\z//;
        my @fields = grep { length } split / {2,}/, $line;
        next if @fields < 4 || $fields[0] !~ /\A[0-9]+\z/ || $fields[1] ne '>';
        my $name = $fields[2];
        my $tags = $fields[3];
        next if $name !~ /\A\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\z/;
        next if $tags !~ /\A[BO DHMW,]+\z/;
        my %names = (B => 'boot', D => 'daily', H => 'hourly', M => 'monthly',
                     O => 'ondemand', W => 'weekly');
        my %seen;
        # A tag list may contain either separate or adjacent tag letters.
        my @tag_names = grep { !$seen{$_}++ }
            map { $names{$_} } grep { exists $names{$_} } split //, $tags;
        next if !@tag_names;
        !$listed{$name}++ or die "ambiguous duplicate Timeshift snapshot listing\n";
        # Timeshift comments pin a snapshot. Boot/hourly are outside the
        # managed daily/weekly/monthly/on-demand retention owner. Preserve
        # these records even when they also carry a managed tag.
        my $protected = @fields > 4 || grep { $_ eq 'boot' || $_ eq 'hourly' } @tag_names;
        push @records, { name => $name, tags => \@tag_names, protected => $protected ? 1 : 0 };
    }
    return sort { $b->{name} cmp $a->{name} } @records;
}

my @managed_tags = qw(daily weekly monthly ondemand);
my %tag_bit = (daily => 1, weekly => 2, monthly => 4, ondemand => 8);
my ($native_attempted, $native_ffi, $native_function, $native_listing);
my $native_directory = '__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/timeshift';

sub _native_function {
    return $native_function if $native_attempted++;
    my $library = "$native_directory/timeshift-native.so";
    my @parent = lstat($native_directory);
    my @info = lstat($library);
    return undef if !@parent || !S_ISDIR($parent[2]) || $parent[4] != 0
        || ($parent[2] & 0022) || !@info || !S_ISREG($info[2])
        || $info[3] != 1 || $info[4] != 0 || $info[5] != 0
        || ($info[2] & 07777) != 0644;
    my $ok = eval {
        require FFI::Platypus;
        $native_ffi = FFI::Platypus->new(api => 2, lib => [$library]);
        $native_ffi->function('timeshift_native_abi' => [] => 'int')->call() == 2
            or die 'unsupported Timeshift native ABI';
        my $function = $native_ffi->function('timeshift_native_plan' =>
            ['string', 'uint', 'uint', 'uint', 'uint'] => 'string');
        my $listing = $native_ffi->function('timeshift_native_listing' =>
            ['string', 'size_t'] => 'string');
        $native_ffi->function('timeshift_native_init' => [] => 'void')->call();
        $native_listing = $listing;
        $native_function = $function;
        1;
    };
    return $ok ? $native_function : undef;
}

sub _native_parser {
    _native_function();
    return $native_listing;
}

sub _valid_native_listing {
    my ($rows) = @_;
    return 0 if ref($rows) ne 'ARRAY' || @{$rows} > 32768;
    my $previous;
    my %allowed = map { $_ => 1 } qw(boot daily hourly monthly ondemand weekly);
    for my $record (@{$rows}) {
        return 0 if ref($record) ne 'HASH' || keys(%{$record}) != 3
            || !defined($record->{name}) || ref($record->{name})
            || $record->{name} !~ /\A[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}\z/
            || (defined($previous) && $previous le $record->{name})
            || ref($record->{tags}) ne 'ARRAY' || !@{$record->{tags}}
            || !defined($record->{protected}) || ref($record->{protected})
            || $record->{protected} !~ /\A[01]\z/;
        my %seen;
        for my $tag (@{$record->{tags}}) {
            return 0 if !defined($tag) || ref($tag) || !$allowed{$tag} || $seen{$tag}++;
            return 0 if ($tag eq 'boot' || $tag eq 'hourly') && !$record->{protected};
        }
        $previous = $record->{name};
    }
    return 1;
}

# One newest-first pass; each unprotected matching tag consumes its own
# allowance even if a different tag has already retained that snapshot.
sub _reference_plan {
    my ($records, $limit) = @_;
    my %remaining = %{$limit};
    my @delete;
    for my $record (@{$records}) {
        next if $record->{protected};
        my $keep = 0;
        for my $tag (@{$record->{tags}}) {
            next if !$remaining{$tag};
            --$remaining{$tag};
            $keep = 1;
        }
        push @delete, $record if !$keep;
    }
    return \@delete;
}

sub _plan_records {
    my ($records, $limit) = @_;
    # Every nonempty inventory uses the same native planning implementation.
    # Invalid input or a missing ABI must defer deletion, never switch parser.
    return [] if !@{$records};
    @{$records} <= 32768
        && !grep { !defined($limit->{$_}) || $limit->{$_} < 0 || $limit->{$_} > 100 } @managed_tags
        or die "unsupported Timeshift native retention input\n";
    my $function = _native_function() or die "required Timeshift native retention ABI unavailable\n";
    my $masks = q{};
    for my $record (@{$records}) {
        my $mask = $record->{protected} ? 16 : 0;
        $mask |= $tag_bit{$_} // 0 for @{$record->{tags}};
        $mask or die "invalid Timeshift retention mask\n";
        $masks .= chr(65 + $mask);
    }
    my $result = $function->call($masks, @{$limit}{@managed_tags});
    defined($result) && length($result) == @{$records}
        && $result =~ /\A[01]+\z/
        or die "invalid Timeshift native retention response\n";
    my @delete;
    for my $index (0 .. $#{$records}) {
        next if substr($result, $index, 1) eq '0';
        my $record = $records->[$index];
        !$record->{protected} or die "native retention selected protected snapshot\n";
        push @delete, $record;
    }
    return \@delete;
}

sub retention_plan {
    my ($self) = @_;

    my $data = $self->_read_json();
    my %limit = (
        daily   => $self->_count($data, 'count_daily'),
        weekly  => $self->_count($data, 'count_weekly'),
        monthly => $self->_count($data, 'count_monthly'),
        ondemand => $self->manual_limit(),
    );
    my @records = $self->_discover();
    return _plan_records(\@records, \%limit);
}

sub run {
    my ($self) = @_;

    my $deleted = 0;
    for my $record (@{ $self->retention_plan() }) {
        my $status = $self->command()->run(
            $self->binary(), '--delete', '--scripted', '--yes', '--quiet',
            '--snapshot', $record->{name},
        );
        $status == 0 or die "Timeshift could not delete expired snapshot $record->{name}\n";
        ++$deleted;
    }
    $self->logger()->info("Timeshift retention removed $deleted expired snapshot(s)")
        if $deleted;
    return $deleted;
}

1;
