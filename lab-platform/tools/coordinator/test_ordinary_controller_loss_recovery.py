import unittest
from ordinary_controller_loss_recovery import prove_ancestry


class ProcessIdentityCoverage(unittest.TestCase):
    def census(self, pairs):
        return [{"p": p, "q": q, "t": str(t) if t is not None else None} for p, q, t in pairs]

    def test_complete_graph_reaches_prelaunch_process(self):
        rows = self.census([(4, 0, 16), (20, 4, 90), (21, 20, 101), (22, 21, 102)])
        self.assertEqual(prove_ancestry(rows, 100, {41,42})["after_cutoff_traced_to_older_parent"], 2)

    def test_unknown_reused_parent_live_workload_permissions_and_cutoff(self):
        base = [(4, 0, 16), (20, 4, 90)]
        for extra in [[(21, 41, 101)], [(42, 4, 90)], [(21, 23, 110)],
                      [(21, 22, 110), (22, 20, 115)], [(21, 21, 110)],
                      [(21, 20, None)], [(21, 20, 101), (21, 20, 102)], [(21, 41, 100)]]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                prove_ancestry(self.census(base + extra), 100, {41,42})


class RecoveryAbsenceOwnerTests(unittest.TestCase):
    def test_controller_reads_two_real_owner_observations_with_exact_roots(self):
        import ordinary_controller_loss_recovery as controller
        import build_resources
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        import json
        root, row, roots = Path("."), {"build_id": "fixture"}, {41, 42}
        census = ProcessIdentityCoverage().census([(4, 0, 16), (20, 4, 90), (21, 20, 101)])
        observed = [{"descendant_roots": [41, 42], "inventory_sha256": sha} for sha in ("a", "b")]
        with patch.object(build_resources, "_main_killed_workload_absence", side_effect=observed) as absence, \
             patch.object(controller.subprocess, "run", return_value=SimpleNamespace(stderr="", stdout=json.dumps(census))) as process:
            result = controller.observe(root, row, 100, roots)
        self.assertEqual([value["inventory_sha256"] for value in result], ["a", "b"])
        self.assertEqual([value["after_cutoff_traced_to_older_parent"] for value in result], [1, 1])
        self.assertEqual(absence.call_count, 2)
        self.assertEqual(process.call_count, 2)
        for call in absence.call_args_list:
            self.assertEqual(call.args, (root, row))
            self.assertEqual(call.kwargs, {"additional_roots": (41, 42)})

    def test_controller_rejects_unknown_second_observation_before_second_census(self):
        import ordinary_controller_loss_recovery as controller
        import build_resources
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        import json
        census = ProcessIdentityCoverage().census([(4, 0, 16), (20, 4, 90)])
        with patch.object(build_resources, "_main_killed_workload_absence",
                side_effect=[{"descendant_roots": [41], "inventory_sha256": "a"}, None]) as absence, \
             patch.object(controller.subprocess, "run", return_value=SimpleNamespace(stderr="", stdout=json.dumps(census))) as process:
            with self.assertRaisesRegex(ValueError, "WORKLOAD_STILL_PRESENT_OR_UNKNOWN"):
                controller.observe(Path("."), {"build_id": "fixture"}, 100, {41})
        self.assertEqual(absence.call_count, 2)
        self.assertEqual(process.call_count, 1)

    def test_incomplete_recovery_checks_each_owner_sample_and_sorted_roots(self):
        import ordinary_incomplete_resource_recovery as incomplete
        import build_resources
        from pathlib import Path
        from unittest.mock import patch
        root, row = Path("."), {"build_id": "fixture"}
        sample = {"descendant_roots": [41, 42], "inventory_sha256": "a"}
        with patch.object(build_resources, "_main_killed_workload_absence", side_effect=[sample, dict(sample, inventory_sha256="b")]) as absence:
            result = incomplete.observe_absence_twice(root, row, [42, 41])
        self.assertEqual([value["inventory_sha256"] for value in result], ["a", "b"])
        self.assertEqual(absence.call_count, 2)
        self.assertEqual(absence.call_args.kwargs, {"additional_roots": (42, 41)})
        for bad in (None, {"descendant_roots": [42, 41]}):
            with self.subTest(bad=bad), patch.object(build_resources, "_main_killed_workload_absence", side_effect=[sample, bad]), \
                 self.assertRaisesRegex(ValueError, "CURRENT_WORKLOAD_ABSENCE_UNAVAILABLE"):
                incomplete.observe_absence_twice(root, row, [42, 41])

if __name__ == "__main__":
    unittest.main()
