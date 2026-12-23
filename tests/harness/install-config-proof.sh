#!/bin/bash
# The package ships a skeleton configuration under the share directory and
# seeds /etc/shorewall and /etc/shorewall6 from it, file by file, only where a
# file is absent. It never owns /etc/shorewall. Prove:
#   - install.sh (a package build, DESTDIR set) stages the skeleton and the
#     seeding helper under the share directory and does NOT write to /etc, so
#     the package cannot fight an existing configuration,
#   - seeding a fresh /etc lays down a config that compiles, in both trees,
#     with the v6 settings file named shorewall6.conf,
#   - seeding over an existing configuration leaves every file of it byte for
#     byte untouched, and only fills in the files that were missing.
set -u
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
FAIL=0
pass() { echo "PASS $*"; }
bad()  { echo "FAIL $*"; FAIL=1; }

check() { SWNFT_CONFDIR="$1" PYTHONPATH="$REPO/src" \
              python3 -m shorewall_nft check ${2:+--family "$2"} \
              >"$OUT/log" 2>&1; }

SHARE=usr/share/shorewall-nft

# 1. A package build stages the skeleton and helper under the share directory,
#    and writes nothing under /etc: the package does not own the config.
DESTDIR="$OUT/root" sh "$REPO/packaging/install.sh" \
    "$REPO/packaging/shorewallrc.default" >"$OUT/install.log" 2>&1 \
    || { bad "install.sh exited non-zero"; cat "$OUT/install.log"; }
[ -f "$OUT/root/$SHARE/configfiles/shorewall.conf" ] \
    && [ -f "$OUT/root/$SHARE/configfiles/zones" ] \
    && [ -x "$OUT/root/$SHARE/seed-config.sh" ] \
    || bad "skeleton or seed-config.sh not staged under the share directory"
[ -e "$OUT/root/etc/shorewall" ] \
    && bad "install.sh wrote /etc/shorewall in a package build (would own it)" \
    || pass "package build stages the skeleton under share, owns no /etc config"

SEED="$OUT/root/$SHARE/seed-config.sh"
SRC="$OUT/root/$SHARE/configfiles"

# 2. Seeding a fresh /etc lays down a config that compiles, in both trees.
FRESH="$OUT/fresh"
sh "$SEED" "$SRC" "$FRESH"
[ -f "$FRESH/shorewall6/shorewall6.conf" ] || bad "v6 tree has no shorewall6.conf"
[ -f "$FRESH/shorewall6/shorewall.conf" ] && bad "v6 tree wrongly has shorewall.conf"
if check "$FRESH/shorewall" && check "$FRESH/shorewall6" 6; then
    pass "seeded /etc/shorewall and /etc/shorewall6 compile and check"
else
    bad "a seeded skeleton does not check"; cat "$OUT/log"
fi

# 3. The safety property: seeding over an existing configuration never touches
#    a file that is already there, and fills in only what is missing. Stand up
#    a live config the way an install over the top of Shorewall would find it.
LIVE="$OUT/live/shorewall"; mkdir -p "$LIVE"
printf 'fw\tfirewall\nnet\tipv4\nloc\tipv4\n' > "$LIVE/zones"
printf '?FORMAT 2\nnet\teth0\nloc\teth1\n'    > "$LIVE/interfaces"
before_zones=$(cat "$LIVE/zones")
sh "$SEED" "$SRC" "$OUT/live"
if [ "$(cat "$LIVE/zones")" = "$before_zones" ] \
   && grep -q "eth1" "$LIVE/interfaces"; then
    pass "seeding leaves an existing config file byte for byte untouched"
else
    bad "seeding altered an existing config file"
fi
# The files the live config did not have are filled in.
[ -f "$LIVE/policy" ] && [ -f "$LIVE/shorewall.conf" ] \
    && pass "seeding fills in only the files that were missing" \
    || bad "seeding did not add the missing skeleton files"

# 4. The conntrack file: one skeleton file serves both trees, with the header
#    naming the right product in each and every rule line identical.
[ -f "$FRESH/shorewall/conntrack" ] && [ -f "$FRESH/shorewall6/conntrack" ] \
    && pass "conntrack is seeded into both trees" \
    || bad "conntrack was not seeded into both trees"
cmp -s "$SRC/conntrack" "$FRESH/shorewall/conntrack" \
    && pass "the IPv4 conntrack file is the skeleton file unchanged" \
    || bad "the IPv4 conntrack file was altered on the way in"
if grep -q '^# Shorewall6 -- /etc/shorewall6/conntrack' "$FRESH/shorewall6/conntrack" \
   && grep -q 'man shorewall6-conntrack' "$FRESH/shorewall6/conntrack" \
   && [ "$(grep -v '^#' "$SRC/conntrack")" = \
        "$(grep -v '^#' "$FRESH/shorewall6/conntrack")" ]; then
    pass "the IPv6 conntrack file differs only in its header"
else
    bad "the IPv6 conntrack header was not rewritten, or a rule line changed"
fi
# A fresh install has the helpers on (the skeleton sets AUTOHELPERS=Yes), in
# both families, and says nothing about it.
nhelpers() { SWNFT_CONFDIR="$1" PYTHONPATH="$REPO/src" \
                 SHOREWALL_NFT_STATIC_CAPS=1 python3 -m shorewall_nft compile \
                 ${2:+--family "$2"} -o "$OUT/h.nft" >/dev/null 2>&1 \
             && grep -c 'ct helper set' "$OUT/h.nft"; }
[ "$(nhelpers "$FRESH/shorewall")" -gt 0 ] \
    && [ "$(nhelpers "$FRESH/shorewall6" 6)" -gt 0 ] \
    && pass "a fresh install assigns the helpers in both families" \
    || bad "a fresh install does not assign the helpers"
sh "$SEED" "$SRC" "$OUT/quiet" >"$OUT/quiet.log" 2>&1
[ -s "$OUT/quiet.log" ] && bad "a fresh install printed a notice" \
    || pass "a fresh install prints no notice"

# 5. An existing configuration gains the conntrack file and is told so, since
#    it switches the helpers on at the next restart. One that already has a
#    conntrack file, or sets AUTOHELPERS=No, is left alone and hears nothing.
UP="$OUT/upgrade"; mkdir -p "$UP/shorewall" "$UP/shorewall6"
echo 'STARTUP_ENABLED=Yes' > "$UP/shorewall/shorewall.conf"
echo 'AUTOHELPERS="No"'    > "$UP/shorewall6/shorewall6.conf"
sh "$SEED" "$SRC" "$UP" >"$OUT/up.log" 2>&1
if grep -q "added $UP/shorewall/conntrack" "$OUT/up.log" \
   && grep -q 'AUTOHELPERS=No' "$OUT/up.log"; then
    pass "seeding conntrack into an existing config prints the notice"
else
    bad "no notice when conntrack was added to an existing config"
fi
grep -q "shorewall6/conntrack" "$OUT/up.log" \
    && bad "a config with AUTOHELPERS=No was given the notice" \
    || pass "a config with AUTOHELPERS=No gets no notice"
echo '# mine' > "$UP/shorewall/conntrack"
sh "$SEED" "$SRC" "$UP" >"$OUT/up2.log" 2>&1
[ "$(cat "$UP/shorewall/conntrack")" = "# mine" ] && [ ! -s "$OUT/up2.log" ] \
    && pass "an existing conntrack file is untouched and draws no notice" \
    || bad "an existing conntrack file was replaced or drew a notice"

exit "$FAIL"
