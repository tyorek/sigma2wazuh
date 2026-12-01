"""Offline tests for deploy/rulediff.py, which gates install.sh --apply."""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy"))
import rulediff

A = '<group>\n  <rule id="101000" level="8">\n    <x>1</x>\n  </rule>\n  <rule id="101001" level="5"><x>2</x></rule>\n</group>'


class RuleDiff(unittest.TestCase):
    def test_identical_and_whitespace_only(self):
        self.assertEqual(rulediff.diff(A, A.replace("\n    ", " ")), ([], [], []))

    def test_addition_only(self):
        b = A.replace("</group>", '<rule id="101900" level="3"><y/></rule></group>')
        self.assertEqual(rulediff.diff(A, b), (["101900"], [], []))

    def test_change_and_removal_are_reported(self):
        b = A.replace('level="8"', 'level="3"').replace('<rule id="101001" level="5"><x>2</x></rule>', "")
        self.assertEqual(rulediff.diff(A, b), ([], ["101001"], ["101000"]))

    def test_missing_live_file_is_all_additions(self):
        self.assertEqual(rulediff.diff("", A), (["101000", "101001"], [], []))


if __name__ == "__main__":
    unittest.main()
