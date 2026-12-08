#!/usr/bin/env python3
"""Goal ranking for the PAL/3 Tamarin models (hn2/pal-spec#171).

Tamarin passes one goal per line as "<index>: <goal>" on stdin and takes the indices on stdout, most
urgent first. The ranking: close dead ends first (deductions of fresh secrets nobody revealed), then
facts and actions that pin down which honest rule produced a message, then the other deductions;
deductions of public values go last.
"""
import re
import sys

SECRET_FRESH = re.compile(r"!KU\( ~(ss|dk|idsk|devsk|ss1|dk1|tk|rs|psk)[\w.]* \)")
PUBLIC_FRESH = re.compile(r"!KU\( (~n\w*[\w.]*|pk\(.*\)|kpk\(.*\)|'.*') \)")


def rank(goal):
    g = re.sub(r"\s+", " ", goal)
    if SECRET_FRESH.search(g):
        return 0
    if re.search(r"Reveal\w*\(", g):
        return 1
    if g.startswith("!KU(") or "!KU(" in g.split("@")[0]:
        if PUBLIC_FRESH.search(g):
            return 9
        if re.search(r"!KU\( (hkdfext|hkdfexp)\(", g):
            return 4
        if re.search(r"!KU\( (aeenc|h|kenc|sign)\(", g):
            return 5
        return 6
    return 3


goals = []
for line in sys.stdin.read().splitlines():
    m = re.match(r"(\d+): (.*)", line)
    if m:
        goals.append((rank(m.group(2)), int(m.group(1))))
for _, i in sorted(goals):
    print(i)
