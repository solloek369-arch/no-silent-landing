import tempfile, unittest
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"source")); sys.path.insert(0,str(ROOT/"tests"))
from publication_gate.bounded_path import resolve_bounded
from publication_gate.identity import identity
from run_cold_campaign import adjudicate, main as campaign, validate_membership

class GateTests(unittest.TestCase):
    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as td: self.assertFalse(resolve_bounded(Path(td),"../outside","CHECKER")["safe"])
    def test_directory_symlink_visible(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/"real").mkdir(); (root/"link").symlink_to(root/"real",target_is_directory=True)
            self.assertEqual(identity(root)["unsafe_paths"][0]["symlink_type"],"directory")
    def test_wrong_reason_hold(self):
        spec={"REQUIRED_FINDING_IDS":["CLAIM_EVIDENCE_CONTRADICTION"],"EXPECTED_TERMINAL_STATUS":"HOLD"}
        self.assertEqual(adjudicate(spec,"HOLD",{"HOLD_LOCAL_PATH_LEAK"}),"WRONG_REASON_HOLD")
    def test_missing_fixture_detected(self): self.assertFalse(validate_membership(["A","B"],[{"fixture_id":"A"}])["valid"])
    def test_forged_kill_rejected(self):
        spec={"REQUIRED_FINDING_IDS":["X"],"EXPECTED_TERMINAL_STATUS":"HOLD"}; self.assertNotEqual(adjudicate(spec,"HOLD",set(),"KILLED_BY_EXPECTED_FINDING"),"KILLED_BY_EXPECTED_FINDING")
    def test_full_campaign(self):
        with tempfile.TemporaryDirectory() as td: self.assertEqual(campaign(Path(td)/"campaign.json"),0)
if __name__=="__main__": unittest.main()
