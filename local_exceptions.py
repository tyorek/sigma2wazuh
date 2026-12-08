"""Site-specific exceptions to converted Sigma rules (sigma2wazuh.yml: local_exceptions).

A local_filters entry adds one "NOT field matches" test to the Sigma rule itself, so it can only exclude on a single
field: filtering 101000 on svchost.exe alone would hide every svchost NewCredentials logon. An exception is a Wazuh
child rule (<if_sid> on every rule converted from that Sigma rule) that matches only when ALL of its fields match.
It carries a low level and no ATT&CK IDs, so the parent alert is replaced by a quiet one: still indexed (level 3),
but out of attack-stories (needs rule.mitre.id and level >= 5) and the triage agent (level >= 7).

Static decoded fields that Wazuh tests with their own option rather than <field> (STATIC: url, id) are allowed too,
for rules on decoders such as npm-access (2026-12-07). srcip (2026-12-07, ADR 0013) is an exact address or CIDR list,
written as one <srcip> per entry (Wazuh's srcip option takes addresses, not regexes; several <srcip> lines OR). Field regexes are whole-value PCRE2 bodies, anchored and case-insensitive like the converter's own. Kept free of
pySigma so the tests also run on the siem.
"""
import re
from xml.sax.saxutils import escape

MAX_LEVEL = 4      # an exception must stay below attack-stories' min_level (5)
MIN_FIELDS = 2     # a one-field exclusion belongs in local_filters
STATIC = ("url", "id", "srcip")   # <url type="pcre2">, <id type="pcre2">; srcip as plain <srcip> address/CIDR


def anchor(body):
    return "(?i)^(?:" + body + ")$"


def build(exceptions, rule_ids, first_id):
    """exceptions: {sigma_id: [{description, level, fields: {field: regex}}]} from the config.
    rule_ids: {sigma_id: [wazuh rule ids converted from it]}. Returns (xml blocks, next free id)."""
    out, rid = [], first_id
    for sigma_id, entries in (exceptions or {}).items():
        parents = rule_ids.get(str(sigma_id))
        if not parents:
            raise ValueError(f"local_exceptions: Sigma rule {sigma_id} was not converted, nothing to make an exception to")
        for e in entries:
            desc = (e.get("description") or "").strip()
            level = int(e.get("level", 3))
            fields = e.get("fields") or {}
            if not desc:
                raise ValueError(f"local_exceptions {sigma_id}: description is required")
            if not 0 <= level <= MAX_LEVEL:
                raise ValueError(f"local_exceptions {sigma_id}: level {level} must be 0-{MAX_LEVEL}")
            if len(fields) < MIN_FIELDS:
                raise ValueError(f"local_exceptions {sigma_id}: needs at least {MIN_FIELDS} fields (one field is a local_filters job)")
            lines = [f'  <rule id="{rid}" level="{level}">',
                     f"    <if_sid>{', '.join(str(p) for p in parents)}</if_sid>"]
            for f, body in fields.items():
                if "." not in f and f not in STATIC:
                    raise ValueError(f"local_exceptions {sigma_id}: field {f!r} must be a dynamic field such as win.eventdata.x"
                                     f" or one of {', '.join(STATIC)}")
                if f == "srcip":
                    import ipaddress
                    for a in (body if isinstance(body, list) else [body]):
                        ipaddress.ip_network(str(a), strict=False)   # raises on anything that is not an address/CIDR
                        lines.append(f"    <srcip>{escape(str(a))}</srcip>")
                    continue
                re.compile(anchor(body))
                if f in STATIC:
                    lines.append(f'    <{f} type="pcre2">{escape(anchor(body))}</{f}>')
                else:
                    lines.append(f'    <field name="{f}" type="pcre2">{escape(anchor(body))}</field>')
            lines.append(f"    <description>Sigma exception: {escape(desc)}</description>")
            lines.append("    <group>sigma,sigma_exception,</group>")
            lines.append("  </rule>")
            out.append(f"  <!-- local exception to {sigma_id} (rules {', '.join(str(p) for p in parents)}) -->\n" + "\n".join(lines))
            rid += 1
    return out, rid
