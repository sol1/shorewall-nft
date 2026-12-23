Name:           shorewall-nft
Version:        0.4.10
Release:        1%{?dist}
Summary:        Shorewall firewall compiler for nftables

License:        GPL-2.0-only
URL:            https://github.com/sol1/shorewall-nft
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

# SELinux policy module (Red Hat family, targeted policy).
%global selinuxtype     targeted
%global selinux_module  shorewall_nft

Requires:       python3 >= 3.7
Requires:       nftables
# Optional: 'shorewall monitor fancy' is an interactive textual app (textual
# pulls in rich). A scripted 'monitor fancy --once' needs only rich. Neither is
# required; the classic 'shorewall monitor' uses only the standard library.
Suggests:       python3-textual, python3-rich
Provides:       shorewall = %{version}-%{release}
Provides:       shorewall6 = %{version}-%{release}
Provides:       shorewall-core = %{version}-%{release}
Obsoletes:      shorewall < 5.2.9
Obsoletes:      shorewall6 < 5.2.9
Obsoletes:      shorewall-core < 5.2.9
Conflicts:      shorewall
Conflicts:      shorewall6
Conflicts:      shorewall-core

%{?systemd_requires}
BuildRequires:  systemd-rpm-macros
# SELinux policy module: built here, loaded from %post.
BuildRequires:  selinux-policy-devel
# Provides the py_byte_compile macro, used to ship precompiled bytecode.
BuildRequires:  python3-devel
# Scriptlet tools, unversioned on purpose. We avoid the selinux_requires macro
# because it pins selinux-policy to the build host's version. This is one noarch
# rpm, built on Fedora and installed on Fedora and EL9 alike, whose policy
# versions differ, so a build-host pin makes it uninstallable on EL9. The
# module declares its own type and references only long-stable base types, so
# any targeted policy loads it. The scriptlets need only semodule (from
# policycoreutils) and selinuxenabled (from libselinux-utils).
Requires(post):   policycoreutils
Requires(post):   libselinux-utils
Requires(postun): policycoreutils

%description
A drop-in replacement for Shorewall that generates nftables rulesets
instead of iptables. It reads an existing /etc/shorewall configuration
unchanged, supplies the same shorewall command, and installs the same
service, so a working Shorewall system moves over without a config
rewrite. Shorewall itself is dormant and does not support nftables;
this fills that gap as distributions drop the iptables compatibility
modules.

%package lite
Summary:        Shorewall Lite runtime for nftables (no compiler)
Requires:       nftables
Requires:       iproute
%{?systemd_requires}

%description lite
The runtime half of shorewall-nft, for a target that cannot run the
compiler: a small embedded system, an OpenWRT router, anything without
Python. Compile the configuration on a full system with shorewall-nft,
deploy the resulting firewall script here, and run it with the
shorewall-lite command. It needs only a POSIX shell, nft and ip, and
does not depend on Python.

%prep
%autosetup

%build
# The compiler is pure Python; nothing to compile there. Build the SELinux
# policy module from its .te/.fc sources.
make -f %{_datadir}/selinux/devel/Makefile -C packaging/selinux %{selinux_module}.pp

%install
# SBINDIR tracks %{_sbindir}, which is /usr/bin on Fedora 42+ (bin and sbin
# unified) and /usr/sbin on older releases, so the commands land where the
# %files list looks for them.
SBINDIR=%{_sbindir} DESTDIR=%{buildroot} packaging/install.sh packaging/shorewallrc.redhat
SBINDIR=%{_sbindir} DESTDIR=%{buildroot} packaging/install-lite.sh packaging/shorewallrc.redhat
# SELinux policy module.
install -D -m 0644 packaging/selinux/%{selinux_module}.pp \
    %{buildroot}%{_datadir}/selinux/packages/%{name}/%{selinux_module}.pp
# Ship the compiled bytecode. The compiler lives under /usr/share, not the
# Python site directory, so the automatic byte-compilation pass skips it and
# the .pyc files would otherwise be written on first run. On an enforcing host
# shorewall_t cannot write under /usr/share, so that first run logs an AVC and
# recompiles every time. Precompiling here ships the __pycache__ in the package.
%py_byte_compile %{python3} %{buildroot}%{_datadir}/shorewall-nft

%files
%license LICENSE
%doc README.md docs/coverage.md docs/migration.md
%{_sbindir}/shorewall
%{_sbindir}/shorewall6
%{_datadir}/shorewall-nft/
%{_unitdir}/shorewall.service
%{_unitdir}/shorewall6.service
%{_unitdir}/shorewall-lsm.service
%{_unitdir}/shorewall-geoip-update.service
%{_unitdir}/shorewall-geoip-update.timer
%{_unitdir}/shorewall-refresh-members.service
%{_unitdir}/shorewall-refresh-members.timer
%{_mandir}/man8/shorewall*.8*
%{_mandir}/man5/shorewall*.5*
%dir %{_datadir}/selinux/packages/%{name}
%{_datadir}/selinux/packages/%{name}/%{selinux_module}.pp
# 0750 like shorewall's own state dir: it holds saved rulesets and resolved
# addresses, which a less-privileged user should not read.
%attr(0750,root,root) %dir %{_localstatedir}/lib/shorewall-nft
# /etc/shorewall is not owned by this package. %post seeds a skeleton there on
# a fresh install, file by file, only where a file is absent, so an install
# over an existing configuration never touches it. The skeleton master lives
# under the share directory.

%files lite
%license LICENSE
%{_sbindir}/shorewall-lite
%{_sbindir}/shorewall6-lite
%{_sbindir}/shorecap
%dir %{_datadir}/shorewall-lite
%dir %{_datadir}/shorewall6-lite
%{_datadir}/shorewall-lite/version
%{_datadir}/shorewall6-lite/version
%{_datadir}/shorewall-lite/shorewallrc
%{_datadir}/shorewall6-lite/shorewallrc
%{_unitdir}/shorewall-lite.service
%{_unitdir}/shorewall6-lite.service
%config(noreplace) %{_sysconfdir}/shorewall-lite/shorewall-lite.conf
%config(noreplace) %{_sysconfdir}/shorewall6-lite/shorewall6-lite.conf
%dir %{_sysconfdir}/shorewall-lite
%dir %{_sysconfdir}/shorewall6-lite
%dir %{_localstatedir}/lib/shorewall-lite
%dir %{_localstatedir}/lib/shorewall6-lite

%post
# Seed a skeleton /etc/shorewall and /etc/shorewall6 for files that are not
# there, so the commands have a configuration to read on a fresh install. An
# existing configuration is left untouched, one file at a time.
if [ -x %{_datadir}/shorewall-nft/seed-config.sh ]; then
    sh %{_datadir}/shorewall-nft/seed-config.sh \
        %{_datadir}/shorewall-nft/configfiles %{_sysconfdir} || :
fi
# Register the unit but do not enable or start it. The admin runs
# `shorewall migrate` or `shorewall start` when ready.
%systemd_post shorewall.service
%systemd_post shorewall6.service
%systemd_post shorewall-lsm.service
%systemd_post shorewall-geoip-update.timer
%systemd_post shorewall-refresh-members.timer
# Load the SELinux policy module. It labels the state directory
# /var/lib/shorewall-nft and adds the runtime directory rules the stock shorewall
# policy lacks (/run/shorewall-nft, /run/shorewall6-nft). A no-op where SELinux
# is disabled.
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{name}/%{selinux_module}.pp
if selinuxenabled 2>/dev/null; then
    # The files were laid down before the module loaded, so relabel the state
    # directory to the type the .fc now gives it.
    restorecon -RF %{_localstatedir}/lib/shorewall-nft %{_localstatedir}/run/shorewall-nft %{_localstatedir}/run/shorewall6-nft 2>/dev/null || :
fi

%preun
%systemd_preun shorewall.service
%systemd_preun shorewall6.service
%systemd_preun shorewall-lsm.service
%systemd_preun shorewall-geoip-update.timer
%systemd_preun shorewall-refresh-members.timer

%postun
%systemd_postun shorewall.service
%systemd_postun shorewall6.service
%systemd_postun shorewall-lsm.service
%systemd_postun shorewall-geoip-update.timer
%systemd_postun shorewall-refresh-members.timer
# Remove the SELinux policy module only on final erase, not on upgrade.
if [ $1 -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} %{selinux_module}
fi

%pretrans
# The old shorewall/shorewall6 packages own /etc/shorewall{,6} as %config.
# When rpm erases them to make way for shorewall-nft it deletes the unmodified
# files and renames the modified ones to .rpmsave. This package does not own
# that configuration (it is the administrator's), so snapshot it here and
# restore it in %posttrans, keeping the admin's config across the swap.
for d in shorewall shorewall6; do
    c=%{_sysconfdir}/$d
    s=%{_localstatedir}/lib/shorewall-nft/preswap/$d
    if [ -d "$c" ] && [ -n "$(ls -A "$c" 2>/dev/null)" ]; then
        rm -rf "$s"; mkdir -p "$s"
        cp -a "$c"/. "$s"/
    fi
done
exit 0

%posttrans
for d in shorewall shorewall6; do
    c=%{_sysconfdir}/$d
    s=%{_localstatedir}/lib/shorewall-nft/preswap/$d
    [ -d "$s" ] || continue
    ( cd "$s" && find . -type f ) | while read -r f; do
        f=${f#./}; dest="$c/$f"
        # restore only what the transaction removed; never overwrite a survivor
        [ -e "$dest" ] || { mkdir -p "$(dirname "$dest")"; cp -a "$s/$f" "$dest"; }
        rm -f "$dest.rpmsave"   # identical to what we just restored
    done
    rm -rf "$s"
done
exit 0

%post lite
# Register the units but do not enable or start them. Deploy a firewall
# and run `shorewall-lite start` when ready.
%systemd_post shorewall-lite.service
%systemd_post shorewall6-lite.service

%preun lite
%systemd_preun shorewall-lite.service
%systemd_preun shorewall6-lite.service

%postun lite
%systemd_postun shorewall-lite.service
%systemd_postun shorewall6-lite.service

%changelog
* Wed Dec 23 2026 Lindsay Harvey <lindsay@sol1.com.au> - 0.4.10-1
- The conntrack file takes NOTRACK and CT:notrack, which exempt a packet
  from connection tracking, DROP, which discards it before tracking, and
  LOG and NFLOG. They were refused with "notrack rules not supported
  yet". NOTRACK, DROP and CT:helper take a log level.
- ?FORMAT 1 and 2 conntrack files are read: SOURCE names a zone, with
  all and all-. A file with no ?FORMAT line is FORMAT 1, as upstream,
  unless its entries begin CT:, which are read as before.
- The conntrack USER column is matched in the output chain. PROTO takes
  tcp:syn and tcp:all; a CT entry on tcp matches the SYN alone unless it
  says tcp:all, as upstream. CT:ctevents and the ctevents helper option
  are honored. expevents, IPTABLES() and the SWITCH column are refused
  with the reason.
- NOTRACK and DROP in stoppedrules take effect. NOTRACK was skipped
  without a message and DROP was an error.
- A $FW entry in stoppedrules works. It became a match on an address
  named after the firewall zone. The stoppedrules SPORT column, which
  was ignored, is matched.
- New documentation page on bypassing connection tracking.

* Wed Dec 23 2026 Lindsay Harvey <lindsay@sol1.com.au> - 0.4.9-1
- The stock conntrack file is installed, for IPv4 and IPv6, and attaches
  the connection tracking helpers (FTP, SIP, TFTP and the rest) as upstream
  does. AUTOHELPERS defaults to Yes when unset, as upstream; it was No.
  HELPERS is honored. An existing configuration that gains the file is
  told so; set AUTOHELPERS=No to keep helpers off.
- shorewall start, restart and reload load the NAT module of each helper
  in use (nf_nat_sip, nf_nat_ftp and the like). Without it a NATed SIP or
  FTP session was tracked but not translated.
- The conntrack file takes the SOURCE, DEST and SPORT columns and a PROTO
  list. A FORMAT 3 entry with no chain suffix means PREROUTING, as upstream.
- The rules HELPER column is accepted. The SIP, FTP, TFTP, SANE, SNMP and
  Amanda macros compile with AUTOHELPERS=No; they failed with "extra
  columns not supported yet". A rule's helper follows the rule's protocol,
  so sip works over tcp.
- The h323 helpers RAS and Q.931 are no longer dropped: the capability
  probed a helper name that does not exist.
- New NFT_DYNAMIC_SET_AUTO_MERGE setting, default No. A dynamic interval
  set, one another program fills, no longer merges adjacent and overlapping
  elements, so each stays removable on its own and Knocknoc can manage the
  set. nft then rejects an overlapping element. Yes restores merging. Sets
  filled from the ipsets file still merge.
- A set a rule names that the ipsets file does not define takes the
  timeout flag, with no default lifetime, so each element may be added
  with its own. When saved sets are loaded, the time since they were
  saved is taken off each element's remaining lifetime, and an element
  that has expired is not restored.
- New documentation pages on the conntrack file and on connection
  tracking helpers.

* Wed Dec 23 2026 Dave Kempe <dave@sol1.com.au> - 0.4.8-1
- New NFLOG and NFLOG(group,size,threshold) log levels, as upstream, after
  a rule's action, in the policy, on maclist entries and in
  TCP_FLAGS_LOG_LEVEL. They become nft log group with snaplen and
  queue-threshold. ULOG is logged through NFLOG.
- Log levels take every upstream form: warning, error and panic, the
  numbers 0 to 7, none, and LOG options as nft log flags. An unknown level
  is an error at its line.
- LOG:level and NFLOG(group) work as actions that log and continue.
- A maclist entry's log level is logged.
- shorewall check no longer blames the kernel when nft cannot parse the
  generated ruleset.

* Tue Dec 22 2026 Dave Kempe <dave@sol1.com.au> - 0.4.7-1
- shorewall trace named a chain out, an nft keyword that nft 0.9 does not
  take as a chain name, so it failed on Debian bullseye. The chains are now
  trace_pre and trace_out.

* Mon Dec 21 2026 Dave Kempe <dave@sol1.com.au> - 0.4.6-1
- New shorewall trace command follows matching packets through the running
  ruleset with nft packet tracing, and names the configuration line or
  policy that decided each one. The trace table is removed when it ends.
- A leading trace followed by another command is still the upstream global
  option. iptrace and noiptrace point at shorewall trace.
- New documentation pages on tracing a packet and on sets.

* Wed Dec 16 2026 Dave Kempe <dave@sol1.com.au> - 0.4.5-1
- The USER column accepts a comma list, as upstream has since 4.5.8. A list
  matches any of its entries; a leading ! matches none of them.
- New :@group USER form matches any member of a group, listed or by primary
  group. nft skgid sees only the effective group, so :group never matched a
  member running under their own primary group. The members are loaded into a
  uid set at start and reload.
- New shorewall refresh-members command and shorewall-refresh-members.timer re-
  read group memberships every minute and update only the sets that changed.
  The timer is installed disabled.
- The SELinux module grants name service access for getent with sssd or LDAP.
- tests/run ignores the tc direct_packets_stat counter, which made a tc case
  fail at random.

* Mon Dec 14 2026 Dave Kempe <dave@sol1.com.au> - 0.4.4-1
- Security: a REDIRECT or DNAT that changes the port accepted the new port
  outright, so it was open on its own from the source zone, ahead of the policy
  (#52). The accept now matches the original destination port, as upstream's
  --ctorigdstport does, when DEST names a port and DPORT is a single port.
  Every earlier release is affected.

* Sat Dec 12 2026 Dave Kempe <dave@sol1.com.au> - 0.4.3-1
- The main table is consulted at priority 999 whenever providers are defined,
  as upstream does under USE_DEFAULT_RT=Yes, not only when a provider has
  balance or fallback (#50). With track-only providers, rtrules and provider
  marks no longer send traffic for connected networks out a provider.
- Routes via a provider gateway carry the interface's address as their source,
  as upstream's do.

* Mon Nov 23 2026 Dave Kempe <dave@sol1.com.au> - 0.4.2-1
- Simple traffic shaping's egress side follows upstream (#48). Each
  tcinterfaces line gets its own qdisc handles. With OUT-BANDWIDTH '-' the
  priority queue is still built. TYPE picks the flow-hash key: external hashes
  on the source, internal on the destination, and '-' adds no flow filter.
  OUT-BANDWIDTH takes rate[:burst[:latency[:peak[:minburst]]]].
- TC_PRIOMAP is honored, with upstream's checks.
- A shaped device that is down at start is skipped with a warning, as upstream
  does, for simple and classful shaping alike.
- tcinterfaces rejects a missing or duplicate INTERFACE and an unknown TYPE, as
  upstream does.

* Mon Nov 23 2026 Dave Kempe <dave@sol1.com.au> - 0.4.1-1
- IN-BANDWIDTH in tcinterfaces and tcdevices accepts upstream's forms: '-' or 0
  for no policing, rate[:burst], and the estimated ~rate[:interval:decay]. The
  policer had a fixed 10kb burst, which dropped GRO aggregates on a fast link
  and cut a 1gbit download to about 2MB/s. Declare a burst, such as
  1gbit:256kb, on a fast link (#46).
- The ingress policer matches upstream. tcdevices uses the basic classifier
  where the kernel has it, and the no-basic fallback on Red Hat family 9 emits
  two u32 policers, keyed on an IPv4 and an IPv6 source.
- The tc parity check compares the ingress filters against upstream, and a
  case can name a capabilities file for both compilers.

* Sat Nov 21 2026 Dave Kempe <dave@sol1.com.au> - 0.4.0-1
- Classful traffic shaping is complete. The tcfilters file classifies traffic
  into an HTB class with a tc u32 filter, by source, destination, protocol and
  port, the same filters upstream emits.
- shorewall status shows traffic shaping: each HTB class with its rate, ceiling
  and live counters, and the root qdisc for simple shaping.
- Simple traffic shaping works on RHEL, Rocky and AlmaLinux 9, whose kernels
  lack cls_basic. The ingress policer falls back to a u32 match-all filter
  (#32).
- On an enforcing Red Hat family host the package ships an SELinux module that
  lets shorewall keep its runtime state under /run, labels
  /var/lib/shorewall-nft, and ships precompiled bytecode, so start no longer
  loses saved state or logs denials (#40).
- shorewall and shorewall6 keep separate runtime state, so running both no
  longer overwrites each other's saved routes and provider state (#42).
- New documentation site at shorewall-nft.org, with an install guide, a
  reference section and how-tos.

* Wed Nov 11 2026 Dave Kempe <dave@sol1.com.au> - 0.3.10-1
- INVALID_DISPOSITION is honored: an INVALID packet that matches no INVALID
  rule takes A_DROP, A_REJECT, DROP, REJECT or CONTINUE, applied after the
  INVALID section (#39).
- shorewall help lists every command with its options, grouped the way the man
  page groups them. -h, --help and <command> --help print it too.
- show routing <dest> [from SRC] [iif IFACE] [mark N] resolves one flow through
  the policy rules, the way ip route get does, and names the provider the
  result selects, for troubleshooting a multi-ISP box.
- A ruleset that nft cannot load for want of a kernel feature now says so and
  points at show capabilities, which lists the base kernel requirements
  (nf_tables, nf_conntrack) as well as the nftables features.
* Tue Oct 20 2026 Dave Kempe <dave@sol1.com.au> - 0.3.9-1
- ?INCLUDE_GLOB reads a directory of configuration fragments in sorted order
  without a shell, and the legacy SHELL cat <glob> form is accepted as a narrow
  migration bridge to it. Any other SHELL command is refused (#37).
- Copying a compiled firewall script no longer carries its SELinux context, so
  saving or reverting a ruleset does not hit a relabel denial on an enforcing
  system such as Rocky Linux 9 (#36).
- The capability probe makes a plain network namespace when it runs as root,
  instead of a user namespace, so it no longer trips an SELinux cap_userns
  denial on an enforcing system. It falls back to a user namespace only for an
  unprivileged or restricted root (#38).
* Sat Oct 03 2026 Dave Kempe <dave@sol1.com.au> - 0.3.8-1
- A params file is always sourced through bash, the way upstream sources it, so
  shell logic works: an export, a conditional assignment, a loop, command
  substitution, or a sourced helper. The previous heuristic read some of these
  line by line and silently dropped the assignments (#34).
- start, restart, reload and stop report their progress, driven by VERBOSITY in
  shorewall.conf and the -v, -q and -vN options. A successful start also prints
  how to list the loaded ruleset.
- shorewall init writes annotated starter files, each naming the file and
  pointing at its man page, the way upstream's shipped configuration files do.
- The Gentoo ebuild blocks installing alongside net-firewall/shorewall, which
  owns the same files, matching the deb and rpm (#35).
* Sat Sep 19 2026 Dave Kempe <dave@sol1.com.au> - 0.3.7-1
- Port knocking is implemented natively. KNOCK and KNOCKSEQUENCE record a
  source's progress through a port sequence in nftables dynamic timed sets,
  and gate the protected service on the final port. An IPv6 knock matches on
  ip6 saddr, a knock listening on several interfaces fans out one rule per
  interface, and a knock port outside 1 to 65535 is a located error (#31).
- Events are implemented natively. SetEvent, ResetEvent and IfEvent record and
  test a source in a dynamic set, and an IfEvent with a hitcount above one
  becomes a rate-tested meter. Knocking and events are refused where nft has no
  dynamic-set support, instead of emitting a ruleset that will not load (#31).
- A params or shorewall.conf setting has an inline comment and a trailing
  semicolon stripped from its value, so a commented-out fragment no longer
  leaks into the compiled ruleset (#33).
* Tue Aug 25 2026 Dave Kempe <dave@sol1.com.au> - 0.3.6-1
- Site macros and actions are found through CONFIG_PATH and in the config
  directory, so a custom macro.<name> under a directory like
  /usr/local/share/shorewall is used without copying it into the shipped set
  (#30).
- The remote commands reject an unknown option instead of taking it as the
  system, and the usage message names the command in play. remote-check is
  added: validate a configuration against a remote Shorewall Lite target's
  kernel without deploying it (#28).
* Thu Aug 20 2026 Dave Kempe <dave@sol1.com.au> - 0.3.5-1
- Remote Shorewall Lite management follows upstream's commands: remote-start,
  remote-reload, remote-restart, remote-getcaps and remote-getrc, with -r for
  the ssh user and the system as a positional. load stays as a deprecated
  alias for remote-start (#28).
- IPv6 NAT emits the unqualified dnat/snat "to" form that nft accepts, instead
  of the rejected "dnat ip6 to". This fixes all IPv6 DNAT and SNAT, and renders
  a Ping/DNAT macro's ICMP type as icmp/icmpv6 type, not a port (#29).
* Wed Aug 05 2026 Dave Kempe <dave@sol1.com.au> - 0.3.0-1
- The configuration-file man pages, shorewall-rules(5) and the rest, are
  generated from Shorewall's own DocBook so they read like upstream, with
  shorewall-nft notes added where a setting maps to a specific nftables
  construct. The command reference documents the verbs that are ours.
- The Shorewall sample configurations are bundled under the share directory.
- A fresh install has a skeleton /etc/shorewall and /etc/shorewall6, seeded
  from %post only for files that are absent, so an install over an existing
  configuration never touches it. The package does not own /etc/shorewall.
- shorewall load gains --capture, which runs shorecap on the target and
  compiles against its kernel; shorewall check -r validates a configuration
  against a remote Shorewall Lite target's kernel.
- The ipsec zone match is proven against a live xfrm SA, and the tunnels file
  opens IKE and ESP so the SA traffic is decrypted and matched.
- A clean install with no configuration reports a located error, not a
  traceback.
* Mon Aug 03 2026 Dave Kempe <dave@sol1.com.au> - 0.2.10-1
- INCLUDE and ?INCLUDE resolve a bare file name through the CONFIG_PATH
  directories, matching upstream, so an include like DMZ.rules is found in a
  rules.d directory named in CONFIG_PATH. CONFIG_PATH was ignored before. The
  file is still looked for next to the including file first.
- The systemd units call the firewall binary at its real install path, taken
  from SBINDIR, instead of hardcoding /usr/sbin. On a unified /usr (Fedora 42
  and later) that is /usr/bin, so the units survive removal of the /usr/sbin
  compatibility symlink.
* Mon Aug 03 2026 Dave Kempe <dave@sol1.com.au> - 0.2.9-1
- Four config-compatibility fixes: a VLAN-interface sysctl uses / separators
  so the dotted name is not split into a path; REDIRECT accepts a service
  name in DEST; a mangle rule from the firewall zone goes in the output
  chain; a snat DEST written interface::address parses cleanly.
- blrules SOURCE and DEST accept a comma-separated zone list, like the rules
  file.
- A per-rule {HELPER=name} assigns a conntrack helper, for example tftp.
- The AutoBL action auto-blacklists a source over a connection rate, using a
  dynamic timed set and a rate meter. Refused on nft too old (0.9.0).
* Fri Jul 31 2026 Dave Kempe <dave@sol1.com.au> - 0.2.8-1
- The firewall starts after the network is online, matching upstream, so
  provider and routes-file routing can reach nexthops on interfaces the
  network manager has brought up. It ordered before the network before,
  failing such configs at boot with "Device for nexthop is not up" (#16).
- More native standard actions: the TCP-flag actions (TCPFlags, RST, FIN,
  NotSyn, dropNotSyn, rejNotSyn), A_REJECT, DropSmurfs, DropDNSrep and
  GlusterFS. Limit and BLACKLIST fail with a located error.
- ?INCLUDE is accepted as the directive spelling of INCLUDE.
- A params file using backtick command substitution is sourced through the
  shell, as $(...) already was.
- A maclist entry with no MAC (a - in the MAC column) verifies by IP alone.
* Wed Jul 29 2026 Dave Kempe <dave@sol1.com.au> - 0.2.7-1
- IPSEC zones: ipsec/ipsec4/ipsec6 scoped to the SA, site-to-site by reqid or
  spi, tunnel mode by outer address, any-SA inbound, and cleartext coexistence
  on a shared interface for per-host encryption. Refused with a located error
  on nft too old for the ipsec match.
- The policy RATE LIMIT and CONNLIMIT columns are honoured.
- The zones file OPTIONS, IN OPTIONS and OUT OPTIONS columns are accepted.
- Standard actions are native: AllowICMPs; the conntrack-state actions New,
  Established, Related, Invalid, Untracked and their wrappers; Broadcast and
  Multicast and their wrappers.
- shorewall show connections lists tracked connections, no hard dependency on
  conntrack-tools.
- A bracketed IPv6 SNAT target SNAT([2001:db8::1]) compiles again.
- A policy-only firewall with no rules file compiles, matching upstream.
- !&interface in a REDIRECT or DNAT original-destination resolves to the
  interface address set, not a literal nft rejects.
* Mon Jul 27 2026 Dave Kempe <dave@sol1.com.au> - 0.2.6-1
- shorewall monitor is back: a classic refreshing view and an interactive
  "monitor fancy" (optional textual) with a zone-flow diagram and a live zone
  selector, driven by the nftables counters when COUNTERS=Yes.
- Upstream address-column forms now compile and match upstream:
  zone:[!]interface, zone:interface:address, the included!excluded exclusion,
  the zone:(...) grouping, and &interface (primary address, resolved at load).
- DNAT from an empty source zone is skipped with a warning, not rejected.
- The RATE LIMIT column now applies to DNAT and REDIRECT.
- &interface resolves in the DNAT and NAT address columns, not just SOURCE/DEST.
- A params file that uses shell logic (loops, include globs, bash builtins) is
  sourced through bash, so bash-form params and their .inc includes work.
  Permissions are checked first, so REQUIRE_SECURE_CONFIG refuses a writable
  params before it is sourced.
- shorewall6 paths infer the IPv6 family; address-column errors are located.
- The state dir /var/lib/shorewall-nft is 0750, like shorewall's.

* Fri Jul 24 2026 Dave Kempe <dave@sol1.com.au> - 0.2.5-1
- Support older nftables (Debian 10/11, Ubuntu 20.04). The compiler probes the
  local nft and kernel and emits the form they load: numeric priorities,
  bitwise flags, no nat family qualifier and a de-concatenated dispatch on old
  nft. NETMAP and ECN are refused with a located error where nft is too old.

* Thu Jul 23 2026 Dave Kempe <dave@sol1.com.au> - 0.2.4-1
- rules: the all/any meta-zone may carry an address, e.g. all:192.168.45.0/24.
- rtrules: bracketed IPv6 addresses parse instead of erroring as interfaces.
- interfaces: the rpfilter option is enforced (a strict reverse-path check).

* Thu Jul 23 2026 Dave Kempe <dave@sol1.com.au> - 0.2.3-1
- Fix #10: upgrading the legacy shorewall rpm no longer loses /etc/shorewall.
  The config is snapshotted in %pretrans and restored in %posttrans.

* Thu Jul 23 2026 Dave Kempe <dave@sol1.com.au> - 0.2.2-1
- Gentoo support: an ebuild, an OpenRC init script and a source install path.

* Wed Jul 22 2026 Dave Kempe <dave@sol1.com.au> - 0.2.1-1
- An upgrade no longer leaves a running firewall down. preinst records which
  stacks were running; postinst reloads them on the new version. A firewall
  stopped by the wider dist-upgrade (a systemd upgrade cycling the service, for
  instance) is brought back rather than left stopped. A fresh install stays
  inert until `shorewall migrate`.

* Tue Jul 21 2026 Dave Kempe <dave@sol1.com.au> - 0.2.0-1
- Shorewall Lite: a runtime-only shorewall-nft-lite package for a target that
  cannot run the compiler (embedded, OpenWRT, anything without Python). Compile
  with `shorewall compile -e`, deploy with `shorewall load SYSTEM`, and run it
  with shorewall-lite. shorecap captures the target's capabilities for
  `--caps`. See docs/lite.md.
- shorewall init bootstraps a clean install: standalone, gateway or three-zone,
  with interfaces from the running system and SSH kept open. An interactive
  wizard, or non-interactive flags. See docs/design/init.md.

* Tue Jul 21 2026 Dave Kempe <dave@sol1.com.au> - 0.1.6-1
- New `shorewall automate` JSON interface for configuration management
  (Ansible): check, status, versioncheck, capabilities, doctor, diff, apply,
  safe-apply (apply with an auto-revert timer), rollback and an idempotent
  migrate. See docs/automation.md.
- Do not warn that the firewall was cleared when upgrading shorewall-nft over
  shorewall-nft; the check ignored the live nft ruleset (issue #9).

* Mon Jul 20 2026 Dave Kempe <dave@sol1.com.au> - 0.1.5-1
- Accept ?FORMAT 3 in the stock conntrack file. The reader capped every file
  at ?FORMAT 2, so shorewall check aborted with "unsupported ?FORMAT 3" before
  reading a rule, on a file the administrator never wrote. Probe the conntrack
  helpers from the running kernel: show capabilities reflects the system, and a
  helper the kernel lacks is gated out rather than emitted into a ruleset that
  fails to load. See the Debian changelog.

* Mon Jul 20 2026 Dave Kempe <dave@sol1.com.au> - 0.1.4-1
- A $FW-sourced DNAT/REDIRECT and a LOCAL one-to-one NAT emit a numeric
  priority on the output nat hook. nft 1.0.2 (Debian 11, Ubuntu 22.04) only
  registers the dstnat priority name at prerouting and rejects it at the output
  hook, so on those systems the ruleset failed to load. See the Debian changelog.

* Mon Jul 20 2026 Dave Kempe <dave@sol1.com.au> - 0.1.3-1
- Fixes found reviewing 0.1.2, plus more manpage-derived config-form coverage.
  A $FW-sourced REDIRECT/DNAT is emitted in the output hook; accounting
  interface:address and a case-insensitive tc full are accepted; a blacklist
  on a multi-interface wildcard zone emits per-interface rules (nft 1.0.2 glob
  set bug); the geoip refill budget is halved for the interval set. A policy
  all!zone exclusion fails with a clear message. See the Debian changelog.

* Mon Jul 20 2026 Dave Kempe <dave@sol1.com.au> - 0.1.2-1
- Fixes found reviewing 0.1.1, plus a coverage suite for documented config
  forms. Restore CONNLIMIT (valid nft, correct at-or-below direction), policy
  all+/any+, accounting any/all and a tcpri ~MAC. A DNAT from an empty zone is
  a located error. geoip refill stays under the netlink budget and loads on
  restart. See the Debian changelog for the full list.

* Mon Jul 20 2026 Dave Kempe <dave@sol1.com.au> - 0.1.1-1
- Fixes found reviewing 0.1.0. Restore compilation of valid config the new
  validators wrongly rejected (uppercase tc units, '-' rate, policy all+/any+
  and named default actions, CONNLIMIT d:/mask). Match TIME rules in local
  time, not UTC. Glob a wildcard interface everywhere (blacklist, netmap).
  Scope a DNAT from a hosts-only zone. Validate USER, ecn/tcpri and the SNAT
  target. Chunk the geoip refill under the netlink budget. See the Debian
  changelog for the full list.

* Sun Jul 19 2026 Dave Kempe <dave@sol1.com.au> - 0.1.0-1
- First public release. Validate configuration tokens at the parse boundary
  as upstream does, report malformed config as a located error instead of a
  traceback, and apply the intra-zone ACCEPT default action. Add RPM packages
  and install-compatibility testing across the Debian, Ubuntu and Red Hat
  families. See the Debian changelog for the full list.

* Mon Jul 13 2026 Dave Kempe <dave@sol1.com.au> - 0.0.10-1
- Complete legacy Shorewall NETMAP compatibility for IPv4 and IPv6 using
  stateful nftables prefix NAT: eight-column netmap files, exclusions,
  NET3, protocol and port qualifiers, and provider-specific mappings.
  SNAT:P and DNAT:T are rejected explicitly (nftables cannot do them).

* Mon Jul 13 2026 Dave Kempe <dave@sol1.com.au> - 0.0.9-1
- show accounting reports the time since the counters were last cleared.
- The link monitor logs a startup line and a periodic heartbeat to the
  journal, and line-buffers its output so logs appear promptly.

* Mon Jul 13 2026 Dave Kempe <dave@sol1.com.au> - 0.0.8-1
- The multi-ISP routing seam is family-aware. shorewall6 emitted ip -4
  commands for IPv6 providers, erroring on the v6 gateway and clobbering
  the identically numbered IPv4 provider and balance tables. It now uses
  ip -6 for shorewall6; IPv4 output is unchanged.

* Mon Jul 13 2026 Dave Kempe <dave@sol1.com.au> - 0.0.7-1
- shorewall show routing and show accounting; accounting CHAIN column,
  COUNT, DONE and named accounting chains with per-direction counters;
  externally filled sets preserved across stop; chunked kernel validation
  fallback for check and migrate on large rulesets (Lindsay Harvey).
- Debian-only packaging fixes (no RPM effect): gzip .deb compression for
  Debian 11, and preserve the running firewall across the package swap
  where the distro Shorewall clears every rule on removal.

* Sat Jul 11 2026 Dave Kempe <dave@sol1.com.au> - 0.0.6-1
- A source or destination column may again mix an address list with an
  ipset, MAC or geoip reference. Upstream fans a mixed column out into one
  rule per element; the compiler now does the same instead of rejecting it.

* Thu Jul 09 2026 Dave Kempe <dave@sol1.com.au> - 0.0.5-1
- migrate no longer nudges about the other stack once it is already on
  shorewall-nft. Label the start line with the family.
* Wed Jul 08 2026 Dave Kempe <dave@sol1.com.au> - 0.0.4-1
- shorewall6 migrate no longer fails on conntrack helpers with no IPv6
  support (irc, netbios-ns, pptp, snmp, amanda skipped for IPv6).
- Ship shorewall6.service so IPv6 starts at boot; migrate enables the
  service for the stack it hands over.
- migrate handles one stack and warns when the other still needs it;
  it clears only its own family's old iptables ruleset.
* Wed Jul 08 2026 Dave Kempe <dave@sol1.com.au> - 0.0.3-1
- Separate family tables: shorewall uses ip shorewall and shorewall6
  uses ip6 shorewall, so both run at once without clobbering each other
  and neither drops the other's protocol.
- migrate tears down the previous Shorewall iptables ruleset.
- Multi-ISP: skip provider interfaces that are down, and route a "-"
  gateway via the device.
* Wed Jul 08 2026 Dave Kempe <dave@sol1.com.au> - 0.0.2-1
- Conflict with, obsolete and provide shorewall6 and shorewall-core so
  install replaces the whole Shorewall family cleanly.
* Tue Jul 07 2026 Dave Kempe <dave@sol1.com.au> - 0.0.1-1
- Initial packaging.
