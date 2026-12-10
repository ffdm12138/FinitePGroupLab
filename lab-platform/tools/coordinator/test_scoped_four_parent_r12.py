"""Exact four-parent input and grant regressions. All builds here are fixture rows."""
import copy
import json
import unittest
from unittest.mock import patch

import full_build_guard_r12 as guard
import scoped_leaf_producer_r12 as native
import scoped_parent_setup_r12 as setup
import test_scoped_parent_union_r12 as prior


def _wire(module, entries):
    header = {"plugins": [], "package": "FinitePGroups", "options": native.OPTIONS, "name": module, "isModule": False}
    prefix = json.dumps(header, ensure_ascii=False).encode()[:-1] + b', "importArts":\n {'
    entries = [json.dumps(key, ensure_ascii=False).encode() + b':\n  ' + json.dumps(val, ensure_ascii=False).encode() for key,val in entries.items()]
    return prefix + b',\n  '.join(entries) + b'},\n "dynlibs": []}'


class FourInputMaps(unittest.TestCase):
    def setUp(self):
        self.fx = prior.ParentMaps()
        with patch.object(prior, "wire", _wire):
            self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        f = self.fx
        self.four = setup.checked_union(four=True)
        self.name = "FinitePGroups.FrontierR4.OldOrdinaryFourth"
        self.path = f.bin / "OnlyFourth.olean"
        f.put(self.path, b"fourth only")
        self.entries = dict(sorted({"OnlyFourth": [[str(self.path)]],
                                    "Common": [[str(f.shared)]]}.items(), reverse=True))
        fourth = {"module": self.name,
                  "setup": f.put(f.root / "fourth.json", _wire(self.name, self.entries)),
                  "olean": f.put(native._output(f.root, self.name), b"fourth canonical"),
                  "historical_complete_map": None}
        self.parents = [*f.records, fourth]

    def build(self, parents=None, target=None):
        f = self.fx
        return self.four.assemble(f.root, target or f.target,
                                  self.parents if parents is None else parents)

    def test_exact_four_way_bytes_and_all_direct_modules(self):
        f = self.fx
        rows = {}
        for entries in [*f.entries, self.entries]:
            rows.update(entries)
        for entry in self.parents:
            rows[entry["module"]] = [[str(native._output(f.root, entry["module"]))]]
        self.assertEqual(self.build(), _wire(f.target, dict(sorted(rows.items(), reverse=True))))

    def test_old_native_maps_and_current_only_ordinary_map(self):
        f = self.fx
        wire = self.build()
        baseline = f.scan(self.parents, wire)
        for parent in f.records:
            changed = copy.deepcopy(self.parents)
            changed[self.parents.index(parent)]["historical_complete_map"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "NATIVE_PARENT_BYTES_CHANGED"):
                f.scan(changed, wire)
        self.path.write_bytes(b"changed old ordinary dependency")
        self.assertNotEqual(f.scan(self.parents, wire), baseline)
        f.shared.write_bytes(b"changed shared dependency")
        with self.assertRaisesRegex(ValueError, "NATIVE_PARENT_BYTES_CHANGED"):
            f.scan(self.parents, wire)

    def test_counts_substitution_aggregate_and_forged_binary(self):
        f = self.fx
        for records in [self.parents[:3], self.parents + self.parents[:1],
                        self.parents[:3] + self.parents[:1]]:
            with self.subTest(count=len(records)), self.assertRaises(ValueError):
                self.build(records)
        for target in ["FinitePGroups", "Audit.FullCertification", f.modules[0], "../else"]:
            with self.assertRaises(ValueError):
                self.build(target=target)
        for bad in [dict(self.parents[-1], setup=f.records[1]["setup"]),
                    dict(self.parents[-1], olean=f.records[1]["olean"]),
                    dict(self.parents[-1], module="FinitePGroups")]:
            with self.assertRaises(ValueError):
                self.build(self.parents[:3] + [bad])
        f.put(native._output(f.root, self.name), b"substituted direct output")
        with self.assertRaisesRegex(ValueError, "DIRECT_BINARY"):
            self.build()

    def test_cross_pair_conflict_and_cycle(self):
        f = self.fx
        def amend(idx, rows):
            old = f.entries[idx] if idx < 3 else self.entries
            name = self.parents[idx]["module"]
            updated = dict(sorted(dict(old, **rows).items(), reverse=True))
            return dict(self.parents[idx], setup=f.put(f.root / ("altered" + str(idx)), _wire(name, updated)))
        bad = amend(3, {"Common": [[str(f.alias)]]})
        with self.assertRaisesRegex(ValueError, "OVERLAP:Common"):
            self.build(self.parents[:3] + [bad])
        left = amend(0, {self.name: [[str(native._output(f.root, self.name))]]})
        right = amend(3, {f.modules[0]: [[str(native._output(f.root, f.modules[0]))]]})
        with self.assertRaisesRegex(ValueError, "CYCLIC_DIRECT_PARENTS"):
            self.build([left, self.parents[1], self.parents[2], right])
        # Both directions cross the partition, but A->D->B is acyclic.
        right = amend(3, {f.modules[1]: [[str(native._output(f.root, f.modules[1]))]]})
        self.assertTrue(self.build([left, self.parents[1], self.parents[2], right]))

    def test_v2_reader_identity_and_v3_reader_tampering(self):
        self.assertEqual(setup.UNION_READER["sha256"],
                         "608c436010819e887138919259e61d69e149a02d6245fa2d3ea59399516a6812")
        with self.assertRaisesRegex(ValueError, "PARENT_COUNT"):
            self.fx.impl.assemble(self.fx.root, self.fx.target, self.parents)
        with patch.object(setup.leaf, "file_bytes", return_value=(b"", {"sha256":"0"*64,"bytes":0})):
            with self.assertRaisesRegex(ValueError, "UNION_READER_BYTES"):
                setup.checked_union(four=True)


class FourInputRegistration(unittest.TestCase):
    def setUp(self):
        self.owner = prior.RegisteredUnion()
        self.owner.setUp()
        self.addCleanup(self.owner.doCleanups)
        self.fx = self.owner.fx
        self.names = self.owner.names + ["FinitePGroups.FrontierR4.Fourth"]
        self.bids = self.owner.bids + ["B-20261119T080011Z-00000025"]
        self.fx.db.execute("insert into builds values(?,?,?,?,?,?,?,?,?,?,?,?)",
                           (self.bids[3],"old","run",native.KIND,self.names[3].replace(".","/")+".lean",
                            "DONE",0,0,"B2","2026-11-19T08:00:00Z","2026-11-19T08:04:30Z","a"*64))
        self.fx.db.commit()

    def registration(self, register=True):
        f = self.fx
        path = f.root / f.target
        path.write_text("".join("import " + n + "\n" for n in self.names), encoding="utf8")
        digest = setup.leaf.file_bytes(f.root, path)[1]["sha256"]
        f.db.execute("update builds set source_fingerprint=? where build_id=?", (digest, f.b1))
        f.db.commit()
        record = {"kind":guard.NATIVE_FOUR_REGISTRATION_KIND, "b1":f.b1, "module":f.module,
                  "source_sha256":digest, "parent_builds":self.bids}
        if register:
            f.register(record)
        return record

    def test_order_all_four_paid_sources_and_registration_version(self):
        f = self.fx
        record = self.registration()
        def resolve():
            spec = setup.resolve(f.root, f.target, f.db)
            self.assertIsInstance(spec, setup.FourParentSubject)
            return setup.source(f.root, spec)
        self.assertEqual(resolve()["sha256"], record["source_sha256"])
        for changed in [dict(record, kind=guard.NATIVE_MULTIPLE_REGISTRATION_KIND),
                        dict(record, kind=guard.NATIVE_REGISTRATION_KIND),
                        dict(record, parent_builds=self.bids[::-1]),
                        dict(record, parent_builds=self.bids[:3]),
                        dict(record, parent_builds=self.bids + [self.bids[1]]),
                        dict(record, parent_builds=self.bids[:3] + [self.bids[0]]),
                        dict(record, parent_builds=self.bids[:3] + [f.b1]),
                        dict(record, module="FinitePGroups"),dict(record, command=["lean","-o","elsewhere"])]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                f.db.execute("savepoint mutation")
                try:
                    f.db.execute("update events set payload=?", (json.dumps(changed),))
                    resolve()
                finally:
                    f.db.execute("rollback to mutation")
                    f.db.execute("release mutation")
        for sql in ["update builds set state='RUNNING' where build_id=?",
                    "update builds set finished_at='2026-11-19T08:11:12Z' where build_id=?"]:
            f.db.execute("savepoint effect")
            f.db.execute(sql,(self.bids[-1],))
            with self.assertRaises(ValueError):
                resolve()
            f.db.execute("rollback to effect")
            f.db.execute("release effect")
        src = f.root / f.target
        src.write_text(src.read_text(encoding="utf8")+"-- changed\n", encoding="utf8")
        with self.assertRaisesRegex(ValueError,"ORIGINAL_SOURCE"):
            resolve()
        self.assertFalse(native._output(f.root, f.module).exists())

    def test_v3_inherits_original_request_and_separate_grant_fence(self):
        # Every prospective/historical rejection in the established test now
        # runs with a V3 registration followed by the untouched synthetic events.
        with patch.object(self.owner,"registration",self.registration):
            self.owner.test_request_grant_owner_fence_and_not_between_request_and_grant()


if __name__ == "__main__":
    unittest.main()
