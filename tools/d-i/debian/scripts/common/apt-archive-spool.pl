#!/usr/bin/perl
# Installer-only APT Pre-Install-Pkgs v1 consumer. APT still owns acquisition,
# authentication, selection and dpkg. Retain native archive inodes cheaply
# before a frontend cleans the archives directory. No media access or hashing
# in the dpkg hook, and no dependency on optional Perl modules.
use strict;
use warnings;
use Fcntl qw(:mode);

my ($archives, $spool, $df) = @ARGV;
sub name_ok {
    return length($_[0]) <= 240
        && $_[0] =~ /\A[a-z0-9][a-z0-9+.-]*_[a-zA-Z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb\z/;
}
sub private_dir {
    my @s = lstat $_[0];
    return @s && S_ISDIR($s[2]) && $s[4] == 0 && $s[5] == 0
        && ($s[2] & 07777) == 0700;
}
sub archive_info {
    my @s = lstat $_[0];
    return unless @s && S_ISREG($s[2]) && $s[4] == 0
        && !($s[2] & 0022) && $s[7] > 0 && $s[7] <= 8589934592;
    return \@s;
}
# The owner supplies canonical target paths. The spool is always a sibling
# of archives on the same filesystem, not inside APT's cleanable directory.
my $enabled = @ARGV == 3 && $> == 0 && defined($archives) && defined($spool)
    && $archives =~ m{\A/(?:[A-Za-z0-9._-]+/)*archives\z}
    && $archives !~ m{/(?:\.|\.\.)/}
    && $spool eq substr($archives, 0, -length('archives')) . '.installer-archive-spool'
    && private_dir($spool);
if ($enabled) {
    my @dir = lstat $archives;
    $enabled = @dir && S_ISDIR($dir[2]) && $dir[4] == 0 && !($dir[2] & 0022);
}
my ($used, $count, $budget) = (0, 0, 0);
my %existing;
if ($enabled) {
    if (opendir my $dh, $spool) {
        while (defined(my $name = readdir $dh)) {
            next unless name_ok($name);
            my $info = archive_info("$spool/$name") or next;
            $existing{$name} = $info;
            $used += $info->[7];
            if (++$count >= 8192) { $enabled = 0; last; }
        }
        closedir $dh;
    } else { $enabled = 0; }
}
$ENV{LC_ALL} = 'C';
if ($enabled && open(my $pipe, '-|', $df, '-Pk', $spool)) {
    my @lines = <$pipe>;
    if (close($pipe) && @lines == 2) {
        my @fields = split ' ', $lines[1];
        if (@fields >= 6 && $fields[3] =~ /\A[0-9]+\z/) {
            # Count retained bytes conservatively, including existing links.
            # Reserve at least 4 GiB for unpacking; never retain >32 GiB.
            my $free = $fields[3] * 1024;
            $budget = int(($free - 4294967296) / 2);
            $budget = 34359738368 if $budget > 34359738368;
        }
    }
}
my ($linked, $bytes) = (0, 0);
umask 077;
# Drain the protocol even when capture is disabled or a limit is reached.
while (defined(my $path = <STDIN>)) {
    next unless $enabled && $budget > 0 && $count < 8192;
    chomp $path;
    next unless index($path, "$archives/") == 0;
    my $name = substr($path, length($archives) + 1);
    next unless name_ok($name);
    my $info = archive_info($path) or next;
    my $old = $existing{$name};
    next if $old && $old->[0] == $info->[0] && $old->[1] == $info->[1];
    my $new_total = $used + $info->[7] - ($old ? $old->[7] : 0);
    next if $new_total > $budget;
    my $destination = "$spool/$name";
    if ($old) {
        my $temporary = "$spool/.incoming.$$";
        next unless link($path, $temporary);
        if (!rename($temporary, $destination)) { unlink $temporary; next; }
    } else {
        next unless link($path, $destination);
        ++$count;
    }
    $existing{$name} = $info;
    $used = $new_total;
    ++$linked;
    $bytes += $info->[7];
}
print STDERR "installer APT archive spool: linked=$linked bytes=$bytes\n" if $linked;
exit 0;
