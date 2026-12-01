"""Offline tests for local_exceptions (no pySigma, no Wazuh): the File History exception to 101000 must match the real
2026-11-30 07:15:20 event and nothing that differs from it in any one field."""
import os, re, sys, unittest, xml.etree.ElementTree as ET
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import local_exceptions as le

CFG = yaml.safe_load(open(os.path.join(os.path.dirname(HERE), "sigma2wazuh.yml")))
TOKEN_ABUSE = "02f7c9c1-1ae8-4c6a-8add-04693807f92f"

# Field values exactly as Wazuh indexed them for the real event (eventchannel doubles the backslashes).
REAL = {"win.system.computer": "desktop-01.home.arpa",
        "win.eventdata.subjectUserSid": "S-1-5-18",
        "win.eventdata.processName": "C:\\\\Windows\\\\System32\\\\svchost.exe",
        "win.eventdata.targetOutboundUserName": "labadmin@home.arpa"}


def rules(exceptions, ids=None, first=101900):
    xml, _ = le.build(exceptions, ids or {TOKEN_ABUSE: [101000]}, first)
    return [ET.fromstring("\n".join(l for l in x.splitlines() if not l.strip().startswith("<!--"))) for x in xml]


def matches(rule, event):
    """Wazuh semantics: every <field> must exist and match (pcre2 here is plain enough for Python re)."""
    for f in rule.findall("field"):
        v = event.get(f.get("name"))
        if v is None or not re.search(f.text, v):
            return False
    return True


class FileHistoryException(unittest.TestCase):
    def setUp(self):
        self.r = rules(CFG["local_exceptions"])

    def test_one_quiet_child_of_101000(self):
        self.assertEqual(len(self.r), 1)
        r = self.r[0]
        self.assertEqual(r.get("id"), "101900")
        self.assertEqual(r.find("if_sid").text, "101000")
        self.assertLessEqual(int(r.get("level")), 4)
        self.assertIsNone(r.find("mitre"), "an exception must carry no ATT&CK IDs (attack-stories keys on them)")
        self.assertNotIn("windows", r.find("group").text, "a group containing 'windows' turns sigma rules into each other's children")

    def test_matches_the_real_event(self):
        self.assertTrue(matches(self.r[0], REAL))

    def test_survives_single_backslashes_and_the_domain_rename(self):
        e = dict(REAL, **{"win.eventdata.processName": "C:\\Windows\\System32\\svchost.exe",
                          "win.system.computer": "desktop-01.ad.example.com",
                          "win.eventdata.targetOutboundUserName": "labadmin@AD.example.com"})
        self.assertTrue(matches(self.r[0], e))

    def test_any_one_field_different_still_alerts(self):
        for f, v in {"win.system.computer": "DESKTOP-K49Q9G5.home.arpa",
                     "win.eventdata.subjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104",
                     "win.eventdata.processName": "C:\\\\Users\\\\labadmin\\\\AppData\\\\Local\\\\Temp\\\\svchost.exe",
                     "win.eventdata.targetOutboundUserName": "administrator@home.arpa"}.items():
            with self.subTest(field=f):
                self.assertFalse(matches(self.r[0], dict(REAL, **{f: v})))

    def test_partial_values_do_not_match(self):
        for f, v in {"win.system.computer": "Xdesktop-01.home.arpa",
                     "win.eventdata.processName": "C:\\\\Windows\\\\System32\\\\svchost.exe.evil",
                     "win.eventdata.targetOutboundUserName": "labadmin@home.arpa.attacker.net"}.items():
            with self.subTest(field=f):
                self.assertFalse(matches(self.r[0], dict(REAL, **{f: v})))

    def test_missing_field_still_alerts(self):
        e = dict(REAL); del e["win.eventdata.targetOutboundUserName"]
        self.assertFalse(matches(self.r[0], e))


class Validation(unittest.TestCase):
    ok = {"description": "x", "level": 3, "fields": {"win.a.b": "1", "win.a.c": "2"}}

    def test_unconverted_sigma_rule_is_an_error(self):
        with self.assertRaises(ValueError):
            le.build({"no-such-id": [self.ok]}, {TOKEN_ABUSE: [101000]}, 101900)

    def test_one_field_is_a_local_filters_job(self):
        with self.assertRaises(ValueError):
            le.build({TOKEN_ABUSE: [dict(self.ok, fields={"win.a.b": "1"})]}, {TOKEN_ABUSE: [101000]}, 101900)

    def test_level_must_stay_below_attack_stories(self):
        with self.assertRaises(ValueError):
            le.build({TOKEN_ABUSE: [dict(self.ok, level=7)]}, {TOKEN_ABUSE: [101000]}, 101900)

    def test_static_field_rejected(self):
        with self.assertRaises(ValueError):
            le.build({TOKEN_ABUSE: [dict(self.ok, fields={"srcip": "1", "win.a.c": "2"})]}, {TOKEN_ABUSE: [101000]}, 101900)

    def test_all_converted_alternatives_are_parents(self):
        r = rules({TOKEN_ABUSE: [self.ok]}, {TOKEN_ABUSE: [101010, 101011]})
        self.assertEqual(r[0].find("if_sid").text, "101010, 101011")


class BuiltFile(unittest.TestCase):
    """The committed sigma_rules.xml must contain exactly the exception the config describes."""
    def test_committed_build_has_the_exception(self):
        x = open(os.path.join(os.path.dirname(HERE), "sigma_rules.xml")).read()
        ids = re.findall(r'<rule id="(\d+)"', x)
        self.assertIn("101900", ids)
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule IDs")
        block = re.search(r'<rule id="101900".*?</rule>', x, re.S).group(0)
        self.assertTrue(matches(ET.fromstring(block), REAL))


if __name__ == "__main__":
    unittest.main()
