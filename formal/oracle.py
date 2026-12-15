#!/usr/bin/env python3
import re
import sys


def rank(goal):
    g = goal
    if "'host-key', 'H'" in g and g.lstrip().startswith("!KU("):
        return 0
    if "~master" in g and g.lstrip().startswith("!KU( ~master"):
        return 0
    if re.search(r"!KU\( mac\(<'delegate'", g):
        return 2
    if re.search(r"!KU\( mac\(<.*'token-signing'", g, flags=re.S):
        return 1
    if g.lstrip().startswith("!KU( ~"):
        return 6
    if g.lstrip().startswith("!KU("):
        return 4
    if re.match(r"\s*(Checked|AuthedReq|Req|FromHonest|ToHost)\(", g):
        return 3
    if re.match(r"\s*(Live|LiveForGrants|GrantLive|ChainOpen)\(", g):
        return 7
    return 5


def main():
    goals = []
    for line in sys.stdin:
        line = line.rstrip("\n")
        m = re.match(r"^\s*(\d+):(.*)$", line)
        if m:
            goals.append((int(m.group(1)), m.group(2)))
    for n, text in sorted(goals, key=lambda t: (rank(t[1]), t[0])):
        print(n)


if __name__ == "__main__":
    main()
