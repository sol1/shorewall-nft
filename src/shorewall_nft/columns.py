"""Column names for each table-oriented file.

Shorewall 4.4.24 and later let a column be given by name instead of by
position, in a trailing {name=value ...} block or after a single ';'
(configuration_file_basics, "Alternate Specification of Column Values").
Each table maps a lower case column name to its position. The names and
positions are the ones the upstream compiler passes to split_line, so a
configuration written for Shorewall means the same thing here. Where the
upstream table depends on ?FORMAT or the address family there is one table
for each.
"""

RULES = {"action": 0, "source": 1, "dest": 2, "proto": 3, "dport": 4,
         "sport": 5, "origdest": 6, "rate": 7, "user": 8, "mark": 9,
         "connlimit": 10, "time": 11, "headers": 12, "switch": 13,
         "helper": 14}

# blrules, macro bodies and action bodies use the rules columns.
BLRULES = RULES
MACRO = RULES

ACTIONS = {"action": 0, "options": 1}

ZONES = {"zone": 0, "type": 1, "options": 2, "in_options": 3,
         "out_options": 4}

INTERFACES_1 = {"zone": 0, "interface": 1, "broadcast": 2, "options": 3}
INTERFACES_2 = {"zone": 0, "interface": 1, "options": 2}

HOSTS = {"zone": 0, "host": 1, "hosts": 1, "options": 2}

POLICY = {"source": 0, "dest": 1, "policy": 2, "loglevel": 3, "limit": 4,
          "rate": 4, "connlimit": 5}

# Upstream calls the first stoppedrules column TARGET; the manual page and
# the sample file head it ACTION. Accept both.
STOPPEDRULES = {"target": 0, "action": 0, "source": 1, "dest": 2,
                "proto": 3, "dport": 4, "sport": 5}

ECN = {"interface": 0, "host": 1, "hosts": 1}

NAT = {"external": 0, "interface": 1, "internal": 2, "allints": 3,
       "local": 4}

NETMAP = {"type": 0, "net1": 1, "interface": 2, "net2": 3, "net3": 4,
          "proto": 5, "dport": 6, "sport": 7}

TCINTERFACES = {"interface": 0, "type": 1, "in_bandwidth": 2,
                "out_bandwidth": 3}

TCPRI = {"band": 0, "proto": 1, "port": 2, "dport": 2, "sport": 3,
         "address": 4, "interface": 5, "helper": 6}

TCDEVICES = {"interface": 0, "in_bandwidth": 1, "out_bandwidth": 2,
             "options": 3, "redirect": 4}

TCCLASSES = {"interface": 0, "mark": 1, "rate": 2, "ceil": 3, "prio": 4,
             "options": 5}

TCFILTERS = {"class": 0, "source": 1, "dest": 2, "proto": 3, "dport": 4,
             "sport": 5, "tos": 6, "length": 7, "priority": 8}

# The IPv4 table has no HEADERS column. Upstream spells DSCP 'scp' in the
# IPv4 table, a typo the manual page does not share; accept both.
MANGLE_4 = {"mark": 0, "action": 0, "source": 1, "dest": 2, "proto": 3,
            "dport": 4, "sport": 5, "user": 6, "test": 7, "length": 8,
            "tos": 9, "connbytes": 10, "helper": 11, "probability": 12,
            "dscp": 13, "scp": 13, "state": 14, "time": 15, "switch": 16}
MANGLE_6 = {"mark": 0, "action": 0, "source": 1, "dest": 2, "proto": 3,
            "dport": 4, "sport": 5, "user": 6, "test": 7, "length": 8,
            "tos": 9, "connbytes": 10, "helper": 11, "headers": 12,
            "probability": 13, "dscp": 14, "state": 15, "time": 16,
            "switch": 17}

PROVIDERS = {"table": 0, "number": 1, "mark": 2, "duplicate": 3,
             "interface": 4, "gateway": 5, "options": 6, "copy": 7}

RTRULES = {"source": 0, "dest": 1, "provider": 2, "priority": 3, "mark": 4}

ROUTES = {"provider": 0, "dest": 1, "gateway": 2, "device": 3,
          "options": 4}

MACLIST = {"disposition": 0, "interface": 1, "mac": 2, "addresses": 3}

PROXYARP = {"address": 0, "interface": 1, "external": 2, "haveroute": 3,
            "persistent": 4}

# FORMAT 1 is the old notrack layout, with no ACTION column.
CONNTRACK_1 = {"source": 0, "dest": 1, "proto": 2, "dport": 3, "sport": 4,
               "user": 5, "switch": 6}
CONNTRACK = {"action": 0, "source": 1, "dest": 2, "proto": 3, "dport": 4,
             "sport": 5, "user": 6, "switch": 7}

ACCOUNTING = {"action": 0, "chain": 1, "source": 2, "dest": 3, "proto": 4,
              "dport": 5, "sport": 6, "user": 7, "mark": 8, "ipsec": 9,
              "headers": 10}

TUNNELS = {"type": 0, "zone": 1, "gateway": 2, "gateways": 2,
           "gateway_zone": 3, "gateway_zones": 3}

MASQ = {"interface": 0, "source": 1, "address": 2, "proto": 3, "port": 4,
        "ipsec": 5, "mark": 6, "user": 7, "switch": 8, "origdest": 9,
        "probability": 10}

SNAT_1 = {"action": 0, "source": 1, "dest": 2, "proto": 3, "port": 4,
          "dport": 4, "ipsec": 5, "mark": 6, "user": 7, "switch": 8,
          "origdest": 9, "probability": 10}
SNAT_2 = {"action": 0, "source": 1, "dest": 2, "proto": 3, "port": 4,
          "dport": 4, "sport": 5, "ipsec": 6, "mark": 7, "user": 8,
          "switch": 9, "origdest": 10, "probability": 11}
