#!/usr/bin/env python3
"""deploy/rulediff.py LIVE NEW -- compare two Wazuh rule files rule by rule (by id, whitespace-normalised).
Prints added / removed / changed rule IDs. Exit 0 when the only differences are added rules (or none),
3 when an existing rule changed or disappeared, so install.sh can refuse an unexpected change."""
import re, sys

RULE = re.compile(r'<rule id="(\d+)".*?</rule>', re.S)


def rules(text):
    return {m.group(1): " ".join(m.group(0).split()) for m in RULE.finditer(text)}


def diff(live_text, new_text):
    a, b = rules(live_text), rules(new_text)
    added = sorted(set(b) - set(a), key=int)
    removed = sorted(set(a) - set(b), key=int)
    changed = sorted((k for k in set(a) & set(b) if a[k] != b[k]), key=int)
    return added, removed, changed


def main():
    live, new = sys.argv[1], sys.argv[2]
    try:
        live_text = open(live).read()
    except FileNotFoundError:
        live_text = ""
    added, removed, changed = diff(live_text, open(new).read())
    print(f"added {len(added)}: {' '.join(added) or '-'}")
    print(f"removed {len(removed)}: {' '.join(removed) or '-'}")
    print(f"changed {len(changed)}: {' '.join(changed) or '-'}")
    sys.exit(3 if removed or changed else 0)


if __name__ == "__main__":
    main()
