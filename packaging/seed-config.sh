#!/bin/sh
# Seed a skeleton /etc/shorewall and /etc/shorewall6, one file at a time, only
# where the file is not already there. An existing configuration, whether from
# an earlier install, a hand-built config, or the Shorewall this package
# replaces, is never touched: every file it holds already exists, so nothing is
# written over it. This is why the package does not own /etc/shorewall. It
# ships the skeleton under the share directory and lays it down from here, from
# install.sh on a source install and from the deb postinst and rpm %post on a
# package install.
#
# Usage: seed-config.sh SRCDIR CONFDIR
set -eu
src=$1
conf=$2
[ -d "$src" ] || exit 0

for prod in shorewall shorewall6; do
    settings="$conf/$prod/shorewall.conf"
    [ "$prod" = shorewall6 ] && settings="$conf/$prod/shorewall6.conf"
    # A settings file here before we seed anything means a configuration
    # already lives in this directory.
    existing=no
    [ -e "$settings" ] && existing=yes
    mkdir -p "$conf/$prod"
    for f in "$src"/*; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        dest="$conf/$prod/$name"
        # The v6 tree names the settings file shorewall6.conf.
        if [ "$name" = shorewall.conf ] && [ "$prod" = shorewall6 ]; then
            dest="$conf/$prod/shorewall6.conf"
        fi
        [ -e "$dest" ] && continue
        if [ "$name" = conntrack ] && [ "$prod" = shorewall6 ]; then
            # One conntrack file serves both trees. Only its header names the
            # product, so rewrite that in the comment lines on the way in and
            # copy every other line as it is.
            sed -e '/^#/s|Shorewall -- /etc/shorewall/|Shorewall6 -- /etc/shorewall6/|' \
                -e '/^#/s|man shorewall-conntrack|man shorewall6-conntrack|' \
                "$f" > "$dest"
        else
            cp "$f" "$dest"
        fi
        # The conntrack file is the one skeleton file that changes what an
        # existing firewall does: with AUTOHELPERS at its default of Yes it
        # attaches the connection tracking helpers. Say so, since nothing
        # else will. A configuration that already sets AUTOHELPERS=No is
        # not affected and is left in peace.
        if [ "$name" = conntrack ] && [ "$existing" = yes ] \
           && ! grep -Eqi "^[[:space:]]*AUTOHELPERS=[\"']?(no|0|off)" "$settings"
        then
            cat >&2 <<EOF
shorewall-nft: added $dest to your existing configuration.
  It attaches the Netfilter connection tracking helpers (FTP, SIP, TFTP and
  others) to connections on their standard ports, from the next
  '$prod restart', unless $settings sets AUTOHELPERS=No.
  To keep helpers off, set AUTOHELPERS=No. To allow only some, list them in
  HELPERS (for example HELPERS=ftp,sip). See shorewall-conntrack(5).
EOF
        fi
    done
done
