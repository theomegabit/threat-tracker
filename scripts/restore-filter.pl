#!/usr/bin/env perl
# Turns `pg_restore --data-only` output into the load that scripts/restore.sh
# runs. Nothing from the input is ever passed on as SQL or as a psql command:
# this program writes every statement itself, from names that exist in the
# installed database, and passes on only COPY data lines, which postgres reads
# as row values up to the "\." line. Anything it does not expect stops it.
#
# Usage: restore-filter.pl SPEC <data.sql >load.sql
# SPEC describes the installed database, one fact per line:
#   table NAME COL,COL,...   sequence NAME [history]
#   version goose N   version river LINE N
# Exit status is non-zero, and the output must not be used, unless the input
# holds exactly those tables and sequences at exactly those schema versions.

use strict;
use warnings;

sub refuse { print STDERR "restore: @_; nothing was changed\n"; exit 1 }

my (%columns, %sequences, %history_sequence, %want_version);
open(my $spec, '<', $ARGV[0]) or refuse('cannot read the description of the installed database');
while (my $line = <$spec>) {
  chomp $line;
  if    ($line =~ /\Atable (\w+) ([\w,]+)\z/) { $columns{$1} = $2 }
  elsif ($line =~ /\Asequence (\w+)( history)?\z/) {
    $sequences{$1} = 1;
    $history_sequence{$1} = 1 if $2;
  }
  elsif ($line =~ /\Aversion (.+)\z/)         { $want_version{$1} = 1 }
}
close $spec;
refuse('the installed database has no tables; run "make up" first') unless %columns;

# The migration history, and the sequences that number its rows, stay as the
# installed release wrote them; the dump's history is only compared with it.
my %history = (goose_db_version => 1, river_migration => 1);

binmode STDIN;
binmode STDOUT;
my (%seen_table, %seen_sequence, %have_version);
my ($table, @names);

while (my $line = <STDIN>) {
  # Real COPY data escapes both, and psql's handling of them differs from ours.
  refuse('the file holds a NUL or carriage return byte') if $line =~ /[\0\r]/;
  if (defined $table) {
    if ($line eq "\\.\n") {
      print $line unless $history{$table};
      undef $table;
      next;
    }
    refuse("the data of table tt.$table is cut short") unless $line =~ /\n\z/;
    if (!$history{$table}) { print $line; next }
    chomp(my $row = $line);
    my %value;
    @value{@names} = split /\t/, $row, -1;
    if ($table eq 'goose_db_version') {
      $have_version{"goose $value{version_id}"} = 1 if $value{is_applied} eq 't';
    } else {
      $have_version{"river $value{line} $value{version}"} = 1;
    }
    next;
  }
  if ($line =~ /\ACOPY tt\.(\w+) \(((?:"?\w+"?, )*"?\w+"?)\) FROM stdin;\n\z/) {
    my ($name, $list) = ($1, $2);
    refuse("the file has data for tt.$name, which this release does not have") unless exists $columns{$name};
    @names = map { my $c = $_; $c =~ tr/"//d; $c } split /, /, $list;
    refuse("the columns of tt.$name differ from this release's") unless join(',', sort @names) eq join(',', sort split /,/, $columns{$name});
    $table = $name;
    $seen_table{$name} = 1;
    print "COPY tt.\"$name\" (", join(', ', map { "\"$_\"" } @names), ") FROM stdin;\n" unless $history{$name};
    next;
  }
  if ($line =~ /\ASELECT pg_catalog\.setval\('tt\.(\w+)', (\d{1,18}), (true|false)\);\n\z/) {
    refuse("the file sets sequence tt.$1, which this release does not have") unless $sequences{$1};
    $seen_sequence{$1} = 1;
    # Not setval: it is never rolled back. ALTER SEQUENCE is, so a load that
    # fails later leaves the sequences alone too. Every sequence counts up by 1.
    print "ALTER SEQUENCE tt.\"$1\" RESTART WITH ", $2 + ($3 eq 'true' ? 1 : 0), ";\n" unless $history_sequence{$1};
    next;
  }
  # The rest of a pg_restore script: read past, never passed on.
  next if $line =~ /\A(?:\n|--.*\n|SET [a-z_]+ = [\w'" ,.-]*;\n|SELECT pg_catalog\.set_config\('search_path', '', false\);\n|\\(?:un)?restrict \w+\n)\z/;
  refuse('the file holds something other than table data: it is not a ThreatTracker backup');
}

refuse("the data of table tt.$table has no end") if defined $table;
for my $name (sort keys %columns) { refuse("the file has no data for table tt.$name: the backup is incomplete") unless $seen_table{$name} }
for my $name (sort keys %sequences) { refuse("the file has no value for sequence tt.$name: the backup is incomplete") unless $seen_sequence{$name} }
refuse('the file is from a different schema version: restore it with the release that made it, then upgrade')
  unless join('|', sort keys %have_version) eq join('|', sort keys %want_version);
