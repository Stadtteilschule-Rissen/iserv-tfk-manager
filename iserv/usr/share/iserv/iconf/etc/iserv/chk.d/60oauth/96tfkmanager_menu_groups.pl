#!/usr/bin/perl -CSDAL
# iserv-tfk-manager: sync the menu entry's visibility with the setting TfkmanagerMenuGroups.
# Empty setting = no check at all, so visibility stays as set under Verwaltung > Navigation.
use strict;
use warnings;
use IServ::Conf;
our $conf;

my @groups = grep { length } map { lc } @{ $conf->{TfkmanagerMenuGroups} // [] };
exit 0 unless @groups;

# SQL string literals; the command sits inside "..." in the chk line, so escape for the shell too.
my $list = 'ARRAY[' . join(',', map { (my $s = $_) =~ s/'/''/g; $s =~ s/(["\\`\$])/\\$1/g; "'$s'" } @groups) . ']';
my $item = q{SELECT id FROM config_ui_menu_item WHERE uri ~ '^https?://[^/]+/tfk-manager/'};
# to_jsonb(g)->>'group': the account column is named "group", which would need double quotes here.
my $wanted = qq{SELECT g.uuid FROM idm_group g WHERE g.deleted IS NULL
                  AND (lower(to_jsonb(g)->>'group') = ANY($list) OR lower(g.name) = ANY($list))};

print <<EOT;
# iserv-tfk-manager: menu visibility from Verwaltung > Einstellungen > Modul: TFK Manager
Test "tfkmanager: menu visibility"
  psql_auto iserv postgres -Atc "
      -- no name matched (typo): leave it, an entry without groups would be visible to everyone
      SELECT NOT EXISTS ($wanted)
          -- compare each matching entry on its own: one unrestricted duplicate must trigger repair
          OR NOT EXISTS (SELECT 1 FROM ($item) i
              WHERE (SELECT coalesce(array_agg(DISTINCT group_id ORDER BY group_id), '{}') FROM config_ui_menu_item_group
                     WHERE item_id = i.id)
                 IS DISTINCT FROM (SELECT coalesce(array_agg(DISTINCT uuid ORDER BY uuid), '{}') FROM ($wanted) w))
    " | grep -qx t
  ---
  psql_auto iserv postgres -c "
      DELETE FROM config_ui_menu_item_group WHERE item_id IN ($item);
      INSERT INTO config_ui_menu_item_group (item_id, group_id) SELECT i.id, w.uuid FROM ($item) i, ($wanted) w;
    "
EOT
