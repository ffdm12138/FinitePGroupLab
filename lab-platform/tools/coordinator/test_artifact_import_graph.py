"""Real private-file and synthetic wire regressions; no Lean/native qualification."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import artifact_import_graph as graph


class ArtifactImportGraphTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="artifact-headers-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "repo with spaces 有限"
        self.root.mkdir()
        self.elan = self.base / "elan"
        self.environment = patch.dict(os.environ, {"ELAN_HOME": str(self.elan)})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.pin = "leanprover/lean4:v4.34.0-rc1"
        self.pinned = self.elan / "toolchains/leanprover--lean4---v4.34.0-rc1"
        self.pinned.mkdir(parents=True)
        self.write(self.root / "lean-toolchain", (self.pin + "\n").encode())
        self.modules = {}
        self.add_module("Init.Prelude", [], module=True, core=True)
        self.add_module("Init", ["Init.Prelude"], module=True, core=True)
        self.add_module("FinitePGroups.Parent", ["Init"], module=False)
        self.basis = {"schema": "LEAN_FROZEN_INPUT_BASIS_V1",
            "scope": "FROZEN_INPUT_SELECTION_NOT_A_MATHEMATICAL_CERTIFICATE",
            "toolchain": self.pin, "root_inputs": [self.ref(self.root / "lean-toolchain", located=True)],
            "toolchain_files": [], "setup_snapshots": [], "modules": self.modules}
        self.basis_path = self.root / "work/session/header-fixture/basis.json"
        self.seal()

    @staticmethod
    def write(path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def ref(self, path, *, located=False):
        data = path.read_bytes()
        where = "repository" if path.is_relative_to(self.root) else "toolchain"
        base = self.root if where == "repository" else self.pinned
        value = {"path": path.relative_to(base).as_posix(), "bytes": len(data),
                 "sha256": hashlib.sha256(data).hexdigest()}
        return {"location": where, **value} if located else value

    def add_module(self, name, imports, *, module, core=False):
        relative = name.replace(".", "/")
        source_root = self.pinned / "src/lean" if core else self.root
        if core and name.split(".")[0] == "Lake":
            source_root = source_root / "lake"
        source = source_root / (relative + ".lean")
        source_text = ("module\nprelude\n" if module else "prelude\n")
        source_text += "".join("import " + item + "\n" for item in imports)
        self.write(source, source_text.encode())
        library = self.pinned / "lib/lean" if core else self.root / ".lake/build/lib/lean"
        refs = []
        for suffix in graph.PARTS if module else ("olean",):
            artifact = library / (relative + "." + suffix)
            self.write(artifact, ("fixture, not Lean: " + name + " " + suffix).encode())
            refs.append(self.ref(artifact, located=True))
        self.modules[name] = {"source": self.ref(source, located=True), "imports": imports, "artifacts": refs}

    def seal(self):
        self.write(self.basis_path, graph.canonical(self.basis))
        self.basis_ref = self.ref(self.basis_path)
        self.query = graph.render_query(self.root, basis_reference=self.basis_ref,
                                        roots=["FinitePGroups.Parent"])

    def rows(self):
        rows = [{"record": "header", "schema": graph.WIRE_SCHEMA, "query_sha256": graph.digest(self.query),
                 "roots": self.query["roots"], "max_modules": graph.MAX_MODULES,
                 "max_output_bytes": graph.MAX_OUTPUT_BYTES}]
        for selected in self.query["modules"]:
            name = selected["module"]
            mode = len(self.modules[name]["artifacts"]) == 5
            for group in ("olean", "ir"):
                for path in selected[group + "_parts"]:
                    signature = path.endswith(".ir.sig")
                    rows.append({"record": "part", "requested_module": name, "group": group,
                        "loaded_path": path, "mapped_bytes": Path(path).stat().st_size,
                        "is_memory_mapped": True, "is_module": mode and not signature,
                        "imports": [] if signature else [
                            {"module": item, "import_all": False, "exported": True, "meta": False}
                            for item in self.modules[name]["imports"]]})
        rows.append({"record": "footer", "visited_modules": len(self.query["modules"]),
                     "input_graph_closed": True, "mathematical_acceptance": False})
        return rows

    @staticmethod
    def wire(rows):
        return b"".join(graph.PREFIX.encode() + graph.canonical(row) for row in rows)

    def parse(self, rows=None):
        return graph.parse_headers(self.root, self.wire(self.rows() if rows is None else rows), self.query)

    def test_actual_graph_has_exact_consumer_schema_and_preserves_basis_order(self):
        result = self.parse()
        self.assertEqual(set(result), {"graph", "observation"})
        self.assertEqual(set(result["graph"]), {"schema", "toolchain", "basis", "modules"})
        self.assertEqual(result["graph"]["schema"], "LEAN_ACTUAL_IMPORT_GRAPH_V1")
        self.assertEqual(result["graph"]["basis"], self.basis_ref)
        for name, record in result["graph"]["modules"].items():
            self.assertEqual(set(record), {"imports", "is_module", "artifacts"})
            self.assertEqual(record["imports"], self.modules[name]["imports"])
            self.assertEqual(record["artifacts"], self.modules[name]["artifacts"])
        self.assertEqual(result["observation"]["part_count"], 11)
        self.assertFalse(result["observation"]["native_evidence_validated"])
        self.assertFalse(result["observation"]["source_artifact_lineage_validated"])
        self.assertFalse(result["observation"]["mathematical_acceptance"])

    def test_lake_root_and_submodule_match_the_manifest_toolchain_layout(self):
        import build_input_manifest as inputs
        self.add_module("Lake.Util.Casing", ["Init"], module=True, core=True)
        self.add_module("Lake", ["Init", "Lake.Util.Casing"], module=True, core=True)
        self.add_module("FinitePGroups.Parent", ["Init", "Lake"], module=False)
        self.seal()
        parsed = self.parse()
        for module, expected_source in (("Lake", "src/lean/lake/Lake.lean"),
                                        ("Lake.Util.Casing", "src/lean/lake/Lake/Util/Casing.lean")):
            source, artifacts = inputs._module_paths(self.root, self.pinned, {}, module)
            self.assertEqual(source, self.pinned / expected_source)
            self.assertEqual(self.modules[module]["source"]["path"], expected_source)
            self.assertEqual(self.modules[module]["source"]["location"], "toolchain")
            row = next(item for item in self.query["modules"] if item["module"] == module)
            self.assertEqual(set(row["olean_parts"] + row["ir_parts"]), {str(path) for path in artifacts})
            self.assertEqual(parsed["graph"]["modules"][module]["artifacts"], self.modules[module]["artifacts"])
        self.assertFalse(parsed["observation"]["native_evidence_validated"])
        self.assertFalse(parsed["observation"]["mathematical_acceptance"])

    def test_lake_old_source_layout_is_rejected_even_with_matching_file_bytes(self):
        module = "Lake.Util.Casing"
        self.add_module(module, ["Init"], module=True, core=True)
        correct = self.pinned / self.modules[module]["source"]["path"]
        old_layout = self.pinned / "src/lean/Lake/Util/Casing.lean"
        self.write(old_layout, correct.read_bytes())
        self.modules[module]["source"] = self.ref(old_layout, located=True)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "MODULE_SOURCE_LAYOUT"):
            self.seal()

    def test_lake_package_shadow_is_rejected_even_with_present_matching_parts(self):
        module = "Lake.Util.Casing"
        self.add_module(module, ["Init"], module=True, core=True)
        record = self.modules[module]
        source = self.root / ".lake/packages/shadow/Lake/Util/Casing.lean"
        self.write(source, (self.pinned / record["source"]["path"]).read_bytes())
        record["source"] = self.ref(source, located=True)
        for index, original in enumerate(record["artifacts"]):
            path = self.root / ".lake/packages/shadow/.lake/build" / original["path"]
            self.write(path, (self.pinned / original["path"]).read_bytes())
            record["artifacts"][index] = self.ref(path, located=True)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "MODULE_SOURCE_LAYOUT"):
            self.seal()

    def test_similar_lake_prefix_cannot_claim_toolchain_layout(self):
        self.add_module("LakeExtras", ["Init"], module=True, core=True)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "PACKAGE_SOURCE_LAYOUT"):
            self.seal()

    def test_lake_artifact_same_size_restored_mtime_still_requires_current_sha(self):
        module = "Lake.Util.Casing"
        self.add_module(module, ["Init"], module=True, core=True)
        self.add_module("FinitePGroups.Parent", ["Init", module], module=False)
        self.seal()
        part = self.pinned / "lib/lean/Lake/Util/Casing.ir"
        before, raw = part.stat(), part.read_bytes()
        part.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(part, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            graph.render_query(self.root, basis_reference=self.basis_ref, roots=["FinitePGroups.Parent"])
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            self.parse()

    def test_render_is_reproducible_with_literal_paths_and_bound_query_digest(self):
        first = graph.render_source(self.query)
        self.assertEqual(first, graph.render_source(copy.deepcopy(self.query)))
        self.assertNotIn("__MAIN_FROZEN_QUERY_JSON__", first)
        self.assertNotIn("__QUERY_SHA256__", first)
        self.assertIn(graph.digest(self.query), first)
        self.assertIn("readModuleDataParts paths", first)
        self.assertNotIn("importModules", first)
        self.assertNotIn("ppExpr", first)
        changed = copy.deepcopy(self.query)
        changed["roots"] = ["Init"]
        self.assertNotEqual(first, graph.render_source(changed))

    def test_render_preserves_ordinary_frozen_bytes_at_the_exact_limit(self):
        expected = graph._READER_TEMPLATE.replace(
            '"__MAIN_FROZEN_QUERY_JSON__"',
            json.dumps(graph.canonical(self.query).decode("utf-8"), ensure_ascii=False),
        ).replace("__QUERY_SHA256__", graph.digest(self.query))
        with patch.object(graph, "MAX_READER_BYTES", len(expected.encode("utf-8"))):
            self.assertEqual(graph.render_source(self.query), expected)

    def test_oversize_escaped_reader_uses_collision_safe_exact_raw_payload(self):
        for content_hashes in (0, 1, 3):
            with self.subTest(content_hashes=content_hashes):
                query = copy.deepcopy(self.query)
                query["basis"]["path"] = "#" * content_hashes + "__QUERY_SHA256__/query.json"
                payload = graph.canonical(query).decode("utf-8")
                ordinary = graph._READER_TEMPLATE.replace(
                    '"__MAIN_FROZEN_QUERY_JSON__"', json.dumps(payload, ensure_ascii=False)
                ).replace("__QUERY_SHA256__", graph.digest(query))
                limit = len(ordinary.encode("utf-8")) - 1
                with patch.object(graph, "MAX_READER_BYTES", limit):
                    source = graph.render_source(query)
                    self.assertEqual(source, graph.render_source(copy.deepcopy(query)))
                prefix, suffix = graph._READER_TEMPLATE.replace(
                    "__QUERY_SHA256__", graph.digest(query)
                ).split('"__MAIN_FROZEN_QUERY_JSON__"')
                self.assertTrue(source.startswith(prefix) and source.endswith(suffix))
                literal = source[len(prefix):-len(suffix)]
                hashes = "#" * (content_hashes + 1)
                opening, closing = "r" + hashes + '"', '"' + hashes
                self.assertTrue(literal.startswith(opening) and literal.endswith(closing))
                self.assertNotIn(closing, payload)
                self.assertEqual(
                    literal[len(opening):-len(closing)].encode("utf-8"),
                    graph.canonical(query),
                )
                self.assertLessEqual(len(source.encode("utf-8")), limit)

    def test_raw_encoding_cannot_bypass_the_reader_byte_limit(self):
        with patch.object(graph, "MAX_READER_BYTES", len(graph.canonical(self.query))):
            with self.assertRaisesRegex(graph.ArtifactGraphError, "RENDERED_READER_BYTE_LIMIT"):
                graph.render_source(self.query)

    def test_truncated_output_missing_footer_and_missing_newline_are_rejected(self):
        raw = self.wire(self.rows())
        for candidate in (raw[:-1], self.wire(self.rows()[:-1]), raw[:50]):
            with self.subTest(length=len(candidate)), self.assertRaises(graph.ArtifactGraphError):
                graph.parse_headers(self.root, candidate, self.query)

    def test_duplicate_part_and_duplicate_json_key_are_rejected(self):
        rows = self.rows()
        rows.insert(-1, copy.deepcopy(rows[1]))
        with self.assertRaisesRegex(graph.ArtifactGraphError, "DUPLICATE_PART"):
            self.parse(rows)
        raw = self.wire(self.rows()).replace(b'"record":"header"', b'"record":"header","record":"header"', 1)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "DUPLICATE_JSON_KEY"):
            graph.parse_headers(self.root, raw, self.query)

    def test_missing_private_part_is_not_inferred_from_other_parts(self):
        rows = self.rows()
        private_path = next(r["olean_parts"][2] for r in self.query["modules"] if r["module"] == "Init")
        incomplete = [r for r in rows if r.get("loaded_path") != private_path]
        self.assertEqual(len(rows) - len(incomplete), 1)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "MISSING_MODULE_PART"):
            self.parse(incomplete)

    def test_extra_module_and_wrong_part_path_are_rejected(self):
        for field, value, reason in (("requested_module", "Extra.Module", "EXTRA_OBSERVED_MODULE"),
                                     ("loaded_path", str(self.base / "other.olean"), "OBSERVED_PART_PATH")):
            rows = self.rows()
            rows[1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(graph.ArtifactGraphError, reason):
                self.parse(rows)

    def test_missing_import_mapping_fails_and_reports_bounded_diagnostic(self):
        rows = self.rows()[:-1]
        rows.append({"record": "missing", "requested_module": "FinitePGroups.Parent", "import": "Unmapped.Parent"})
        with self.assertRaisesRegex(graph.ArtifactGraphError, "UNMAPPED_ACTUAL_IMPORT") as raised:
            self.parse(rows)
        self.assertEqual(raised.exception.details["missing_imports"],
                         [{"from_module": "FinitePGroups.Parent", "module": "Unmapped.Parent"}])
        rows = self.rows()
        rows[1]["imports"][0]["module"] = "Unmapped.Parent"
        with self.assertRaisesRegex(graph.ArtifactGraphError, "UNMAPPED_ACTUAL_IMPORT"):
            self.parse(rows)

    def test_actual_artifact_graph_source_drift_is_refused_with_exact_difference(self):
        rows = self.rows()
        parent = next(r for r in rows if r.get("requested_module") == "FinitePGroups.Parent")
        parent["imports"].append({"module": "Init.Prelude", "import_all": True, "exported": False, "meta": True})
        with self.assertRaisesRegex(graph.ArtifactGraphError, "ARTIFACT_SOURCE_IMPORT_DRIFT") as raised:
            self.parse(rows)
        self.assertEqual(raised.exception.details, {"module": "FinitePGroups.Parent",
            "source_imports": ["Init"], "artifact_imports": ["Init", "Init.Prelude"]})

    def test_same_size_changed_artifact_with_restored_mtime_rejects_sha(self):
        rows = self.rows()
        path = Path(self.query["modules"][0]["olean_parts"][0])
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            self.parse(rows)

    def test_mtime_only_change_and_identical_recreation_keep_content_identity(self):
        rows = self.rows()
        path = Path(self.query["modules"][0]["olean_parts"][0])
        before, raw = path.stat(), path.read_bytes()
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1000000000))
        self.parse(rows)
        path.unlink()
        path.write_bytes(raw)
        self.parse(rows)

    def test_changed_source_bytes_reject_even_with_unchanged_artifacts(self):
        rows = self.rows()
        path = self.root / self.modules["FinitePGroups.Parent"]["source"]["path"]
        raw = path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with self.assertRaisesRegex(graph.ArtifactGraphError, "INPUT_SHA_CHANGED"):
            self.parse(rows)

    def test_module_mode_and_flag_types_are_checked(self):
        for field, value, reason in (("is_module", True, "ACTUAL_MODULE_MODE"),
                                     ("is_module", 1, "OBSERVED_PART_TYPES"),
                                     ("mapped_bytes", True, "OBSERVED_PART_TYPES")):
            rows = self.rows()
            rows[1][field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(graph.ArtifactGraphError, reason):
                self.parse(rows)
        rows = self.rows()
        rows[1]["imports"][0]["meta"] = 1
        with self.assertRaisesRegex(graph.ArtifactGraphError, "IMPORT_FIELDS"):
            self.parse(rows)

    def test_query_and_footer_binding_cannot_be_substituted(self):
        for where, field, value, reason in ((0, "query_sha256", "0" * 64, "WIRE_HEADER"),
                                            (-1, "visited_modules", 2, "FOOTER_MODULE_COUNT"),
                                            (-1, "mathematical_acceptance", True, "WIRE_FOOTER")):
            rows = self.rows()
            rows[where][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(graph.ArtifactGraphError, reason):
                self.parse(rows)

    def test_import_cycle_and_unreachable_module_are_rejected(self):
        rows = self.rows()
        for row in rows:
            if row.get("requested_module") == "Init.Prelude" and row["group"] == "olean":
                row["imports"] = [{"module": "FinitePGroups.Parent", "import_all": False, "exported": True, "meta": False}]
        with self.assertRaisesRegex(graph.ArtifactGraphError, "ACTUAL_IMPORT_CYCLE"):
            self.parse(rows)
        rows = self.rows()
        rows[1]["imports"] = []
        with self.assertRaisesRegex(graph.ArtifactGraphError, "EXTRA_UNREACHABLE_MODULE"):
            self.parse(rows)

    def test_missing_reachable_module_is_rejected(self):
        rows = [r for r in self.rows() if r.get("requested_module") != "Init.Prelude"]
        with self.assertRaisesRegex(graph.ArtifactGraphError, "MISSING_MODULE_HEADER"):
            self.parse(rows)

    def test_query_path_escape_duplicate_and_part_order_are_rejected(self):
        variants = []
        duplicate = copy.deepcopy(self.query)
        duplicate["modules"].append(copy.deepcopy(duplicate["modules"][-1]))
        variants.append(duplicate)
        order = copy.deepcopy(self.query)
        order["modules"][1]["ir_parts"].reverse()
        variants.append(order)
        escape = copy.deepcopy(self.query)
        escape["modules"][0]["olean_parts"][0] = str(self.root / ".." / "FinitePGroups/Parent.olean")
        variants.append(escape)
        for query in variants:
            with self.subTest(query=query), self.assertRaises(graph.ArtifactGraphError):
                graph.render_source(query)

    def test_swapped_module_artifact_binding_in_resealed_basis_is_rejected(self):
        self.basis["modules"]["FinitePGroups.Parent"]["artifacts"][0] = self.modules["Init"]["artifacts"][0]
        with self.assertRaisesRegex(graph.ArtifactGraphError, "ARTIFACT_MODULE_LAYOUT"):
            self.seal()

    def test_real_symlinked_artifact_is_refused(self):
        path = Path(self.query["modules"][0]["olean_parts"][0])
        outside = self.base / "outside.olean"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        try:
            path.symlink_to(outside)
        except OSError:
            self.skipTest("symlink creation is unavailable")
        with self.assertRaisesRegex(graph.ArtifactGraphError, "NONCANONICAL_PATH|REPARSE_PATH"):
            graph.render_query(self.root, basis_reference=self.basis_ref, roots=["FinitePGroups.Parent"])

    def test_output_bounds_and_nonwire_lines_are_rejected(self):
        raw = self.wire(self.rows())
        with patch.object(graph, "MAX_OUTPUT_BYTES", len(raw) - 1), self.assertRaisesRegex(
                graph.ArtifactGraphError, "OUTPUT_BOUND"):
            graph.parse_headers(self.root, raw, self.query)
        with self.assertRaisesRegex(graph.ArtifactGraphError, "WIRE_PREFIX"):
            graph.parse_headers(self.root, b"unbound stdout\n" + raw, self.query)


if __name__ == "__main__":
    unittest.main()
