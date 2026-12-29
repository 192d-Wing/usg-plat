#!/usr/bin/env python3
# model.py <plat.nft> <iif> <oif> <src> <dst> [icmpv6-type-name]
# Prints the verdict ("accept" or "drop") the forward chain written by
# plat-tun-setup.sh gives one IPv4 or IPv6 packet. A model of the few nft
# matches that script uses, for hosts without nft; anything else is an error.
# steer-case.sh and run-case.sh check the same rules on a real kernel.
import ipaddress
import re
import sys

path, iif, oif, src, dst = sys.argv[1:6]
icmp = sys.argv[6] if len(sys.argv) > 6 else None
src, dst = ipaddress.ip_address(src), ipaddress.ip_address(dst)
NAMES = {"iifname": iif, "oifname": oif}
MATCH = re.compile(
    r"(iifname|oifname|ip6? [sd]addr|icmpv6 type) (!= )?(\{[^}]*\}|\S+) (?=\S)"
)


def values(text):
    return [v.strip().strip('"') for v in text.strip("{} ").split(",")]


def matches(key, value):
    if key in NAMES:
        return NAMES[key] in value
    if key == "icmpv6 type":
        return icmp in value
    family, field = key.split()
    if src.version != (6 if family == "ip6" else 4):
        return None  # another family: the rule cannot match, negated or not
    addr = src if field == "saddr" else dst
    return any(addr in ipaddress.ip_network(v) for v in value)


def verdict(rule):
    hit = True
    while m := MATCH.match(rule):
        r = matches(m[1], values(m[3]))
        hit = hit and r is not None and r != bool(m[2])
        rule = rule[m.end():]
    m = re.fullmatch(r'(?:counter )?(accept|drop)(?: comment "[^"]*")?', rule)
    if not m:
        sys.exit("model.py: unsupported rule: " + rule)
    return m[1] if hit else None


chain = None
with open(path) as f:
    for line in map(str.strip, f):
        if line == "chain forward {":
            chain = "open"
        elif chain and line == "}":
            break
        elif chain and line.startswith("type "):
            chain = re.search(r"policy (accept|drop);", line)[1]
        elif chain and line and not line.startswith("#"):
            if v := verdict(line):
                chain = v
                break
print(chain or sys.exit("model.py: no forward chain"))
