"""Bind the single newly admitted explicit Mathlib import to its paid project parent."""
import hashlib
import os
import re
from pathlib import Path

import theorem_tree_leaf as leaf

SEED = {'b1': 'B-20261119T165804Z-6289ed6f',
 'contract': 'fb15e627e2fd6ddca35becd6d722421b440a8877690c93112cf0c07276f2fc67',
 'digest': 'a52e24e8dc602f2c84c9b71a03dfdeec1d10bb3025bd90b599262ae2ec7d39c2',
 'edges': [{'imported': 'FinitePGroups.FrontierR4.UpperInnerCocycle',
            'original_import_info': ['FinitePGroups.FrontierR4.UpperInnerCocycle', False, False, False],
            'parent': 'FinitePGroups.FrontierR4.NativePowerInvariants'},
           {'imported': 'FinitePGroups.Foundations.OmegaMho',
            'original_import_info': ['FinitePGroups.Foundations.OmegaMho', False, False, False],
            'parent': 'FinitePGroups.FrontierR4.UpperInnerCocycle'},
           {'imported': 'Mathlib',
            'original_import_info': ['Mathlib', False, False, False],
            'parent': 'FinitePGroups.Foundations.OmegaMho'},
           {'imported': 'Mathlib.LinearAlgebra.Dual.Lemmas',
            'original_import_info': ['Mathlib.LinearAlgebra.Dual.Lemmas', False, False, False],
            'parent': 'Mathlib'}],
 'external': 'Mathlib.LinearAlgebra.Dual.Lemmas',
 'git_blob_sha256': {'Mathlib': 'd793c8c3f54e9568002094c2e0e4efb068a92782d2ca2bb534dc0fb2ed5e5235',
                     'Mathlib.LinearAlgebra.Dual.Lemmas': 'a8f169f8c0fd4243d770b6d63188eddcb47e73c5e9aaa803fe1b60f6b6fd295a'},
 'parent': 'FinitePGroups.FrontierR4.NativePowerInvariants',
 'parent_build': 'B-20261118T025437Z-4e7e8065',
 'pin': 'de5ce8a9a66a4aa68a9bdbb35b63a06d34d9ca11',
 'refs': {'FinitePGroups.Foundations.OmegaMho:ilean': {'bytes': 64280,
                                                       'path': '.lake/build/lib/lean/FinitePGroups/Foundations/OmegaMho.ilean',
                                                       'sha256': '717f9799f2e0c8f394c813063d5f0135365f428a49f8121c337ec68d697b7263'},
          'FinitePGroups.Foundations.OmegaMho:olean': {'bytes': 436376,
                                                       'path': '.lake/build/lib/lean/FinitePGroups/Foundations/OmegaMho.olean',
                                                       'sha256': '735b9190da4715f71751d1f5e17c9c26d0bad1d04b66ad75ff5fada3b976afbc'},
          'FinitePGroups.Foundations.OmegaMho:source': {'bytes': 29593,
                                                        'path': 'FinitePGroups/Foundations/OmegaMho.lean',
                                                        'sha256': '277db601cbb6c6ff3e0d086ecc1954c4dc65cb54e6482da34fbe7e12c734d859'},
          'FinitePGroups.FrontierR4.NativePowerInvariants:ilean': {'bytes': 47783,
                                                                   'path': '.lake/build/lib/lean/FinitePGroups/FrontierR4/NativePowerInvariants.ilean',
                                                                   'sha256': 'abec7cbd84805891235cbf6c84903f8d8c9a29a065aa0dfde2295568d46e2710'},
          'FinitePGroups.FrontierR4.NativePowerInvariants:olean': {'bytes': 322544,
                                                                   'path': '.lake/build/lib/lean/FinitePGroups/FrontierR4/NativePowerInvariants.olean',
                                                                   'sha256': '0cb46e22f7c12b86d833a16dfcde210337f630313e6057038d5cde6487271602'},
          'FinitePGroups.FrontierR4.NativePowerInvariants:output': {'bytes': 7659,
                                                                    'path': '.coord/build_exit/B-20261118T025437Z-4e7e8065.module.outputs.json',
                                                                    'sha256': '4d44cf89f287c7473a6ef31ea9cf5ac020341f902d22c26d4bba20f50228a124'},
          'FinitePGroups.FrontierR4.NativePowerInvariants:source': {'bytes': 11304,
                                                                    'path': 'FinitePGroups/FrontierR4/NativePowerInvariants.lean',
                                                                    'sha256': '3b9eaefe69dae50dba7ee2c219264b8ce93d7a7af6081238b51894bafe6e44f6'},
          'FinitePGroups.FrontierR4.UpperInnerCocycle:ilean': {'bytes': 156055,
                                                               'path': '.lake/build/lib/lean/FinitePGroups/FrontierR4/UpperInnerCocycle.ilean',
                                                               'sha256': 'e99854ae046fa37d83712b184a9f673b1f8917ddfb53f6e2845dc71dc872fe9d'},
          'FinitePGroups.FrontierR4.UpperInnerCocycle:olean': {'bytes': 1421128,
                                                               'path': '.lake/build/lib/lean/FinitePGroups/FrontierR4/UpperInnerCocycle.olean',
                                                               'sha256': 'e5ebdfd7bb6260606da10e56a32fabe7b196246a445fabc737bc21a839fd4386'},
          'FinitePGroups.FrontierR4.UpperInnerCocycle:output': {'bytes': 7562,
                                                                'path': '.coord/build_exit/B-20261117T223421Z-90bd014e.module.outputs.json',
                                                                'sha256': 'e0608087f7bdff58307d59b75f7af1300890ee273d532f0b6f6485ee2bf85950'},
          'FinitePGroups.FrontierR4.UpperInnerCocycle:source': {'bytes': 40553,
                                                                'path': 'FinitePGroups/FrontierR4/UpperInnerCocycle.lean',
                                                                'sha256': '2566924e2eeb4d1e0e8385b3ceb92152e3479c88eb4397b72874ec8de0e7cdfd'},
          'Mathlib.LinearAlgebra.Dual.Lemmas:ilean': {'bytes': 139038,
                                                      'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.ilean',
                                                      'sha256': '5e872286255321cfe35545dff5f51c884bd470a03bd65704b6e91d7bd620c29b'},
          'Mathlib.LinearAlgebra.Dual.Lemmas:olean': {'bytes': 993024,
                                                      'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.olean',
                                                      'sha256': '805777ea519b6ca325da8b2b226eca250272fbfa9cd05b7dce8da5a8737ce3b8'},
          'Mathlib.LinearAlgebra.Dual.Lemmas:source': {'bytes': 49515,
                                                       'path': '.lake/packages/mathlib/Mathlib/LinearAlgebra/Dual/Lemmas.lean',
                                                       'sha256': 'c02e75b3a6cbee0dc41fe4a2e44f4be35128c2311b87e8ebbfea4b13b28ff7cc'},
          'Mathlib:ilean': {'bytes': 520281,
                            'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib.ilean',
                            'sha256': '7941131b12f96e247d5370a019e8831725677e3b7c338c6a0d452b4122d31fc4'},
          'Mathlib:olean': {'bytes': 768424,
                            'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean',
                            'sha256': '19c27c687c70521aed351663c9be7bfb1be374af13dccefb206f1b47b56f1992'},
          'Mathlib:source': {'bytes': 461961,
                             'path': '.lake/packages/mathlib/Mathlib.lean',
                             'sha256': 'f0479355872108414ff3fb8a3af5cbf719ceaf487441853bd415a8ff4b7074c5'},
          'acceptance': {'bytes': 2176,
                         'path': 'work/session/R12-20261119/main/r0_center_acceptance01.json',
                         'sha256': 'ddcc9713f8fe53662259ef1fc5cfa118f1bf563b68ebc404c8b65be24518bc20'},
          'environment': {'bytes': 1707682,
                          'path': 'work/session/R12-20261119/main/verified_original_frontiers/r0_center_outside_frattini_environment01.json',
                          'sha256': 'f5f3480f4976432c2c4d20d9fab75240c23c846d9d8de641a35d891d79581272'},
          'facet:Lemmas.ir': {'bytes': 22816,
                              'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.ir',
                              'sha256': 'e32ebc725203c6c072f226c3758039328681806386acbdb1767d3e102520a7c9'},
          'facet:Lemmas.ir.sig': {'bytes': 176,
                                  'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.ir.sig',
                                  'sha256': 'ecc97369260b220f44c8ebf7c5b8b02b476c3c105e94618c22c1092a7894ffcb'},
          'facet:Lemmas.olean': {'bytes': 993024,
                                 'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.olean',
                                 'sha256': '805777ea519b6ca325da8b2b226eca250272fbfa9cd05b7dce8da5a8737ce3b8'},
          'facet:Lemmas.olean.private': {'bytes': 2604552,
                                         'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.olean.private',
                                         'sha256': '0326d4ef81bcb2b87f917eb8e1cc8535d8ab11fbf03d53e72ea8ce5ba8200062'},
          'facet:Lemmas.olean.server': {'bytes': 39208,
                                        'path': '.lake/packages/mathlib/.lake/build/lib/lean/Mathlib/LinearAlgebra/Dual/Lemmas.olean.server',
                                        'sha256': 'a017781cfc7bf1e2cb7c73229b88db10e41ea68658720f4d1efdf28455594208'},
          'manifest': {'bytes': 3155,
                       'path': 'lake-manifest.json',
                       'sha256': 'a1b01d8d7172f3d28c9bf46750a9f0e1df611b36d4b91e552b468aa445e42702'}},
 'registry_row': {'acceptance': {'path': 'work/session/R12-20261119/main/r0_center_acceptance01.json',
                                 'sha256': 'ddcc9713f8fe53662259ef1fc5cfa118f1bf563b68ebc404c8b65be24518bc20'},
                  'asset_id': 'R12-P02-R0-CENTER-OUTSIDE-FRATTINI',
                  'profile': 'CURRENT_MATH_ASSET_V2',
                  'schema': 'MATH_ASSET_ACCEPTANCE_V2'},
 'schema': 'R12_ONE_PAID_EXTERNAL_IMPORT_V1',
 'snapshot': '263f64240feafde92c3c3aebc9211da4cca205940fdbbf20c474310076bac005',
 'target': 'FinitePGroups.FrontierR4.PGroupCenterCharacterRank'}

def require(ok, label):
    if not ok:
        raise ValueError("REGISTERED_MATHLIB_IMPORT:" + label)


def proof():
    """A short immutable binding for the exact dependency evidence and its two current-only facets."""
    return {
        "schema": SEED["schema"],
        "external": SEED["external"],
        "qualification_sha256": hashlib.sha256(leaf.canonical(SEED)).hexdigest(),
        "historical_certificate": SEED["refs"]["acceptance"],
        "registered_environment": SEED["refs"]["environment"],
        "current_ir": [SEED["refs"]["facet:Lemmas.ir.sig"], SEED["refs"]["facet:Lemmas.ir"]],
    }


def supported(spec):
    return (spec.module, spec.digest, spec.b1, getattr(spec, "parent_module", None),
            getattr(spec, "parent_build", None)) == (
        SEED["target"], SEED["digest"], SEED["b1"], SEED["parent"], SEED["parent_build"])


def validate_table(table, paths):
    """Require the one exact sealed facet list with no repeated or case-aliased module/path."""
    external = SEED["external"]
    require(isinstance(table, dict) and table.get(external) == paths, "IMPORT_ARTIFACTS")
    selected = {os.path.normcase(path) for group in paths for path in group}
    for name, groups in table.items():
        if name == external:
            continue
        require(name.casefold() != external.casefold(), "MODULE_ALIAS")
        for group in groups:
            require(all(os.path.normcase(path) not in selected for path in group), "ARTIFACT_ALIAS")


def reject_shadow(root, revisions):
    relative = Path(*SEED["external"].split("."))
    for package in [root] + [root / ".lake/packages" / name for name in revisions if name != "mathlib"]:
        source = package / relative
        binary = package / ".lake/build/lib/lean" / relative
        for path in [source.with_suffix(".lean")] + [
                Path(str(binary) + ext) for ext in (".olean", ".olean.server", ".olean.private", ".ir.sig", ".ir")]:
            require(not os.path.lexists(path), "IMPORT_SHADOW")


def registry_rows(raw):
    rows = [leaf.strict_json(line) for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    require(all(isinstance(row, dict) and isinstance(row.get("asset_id"), str) and row["asset_id"]
                for row in rows), "MALFORMED_REGISTRY_ROW")
    return rows


def verify(root, spec, parent, revisions):
    root = Path(root).resolve()
    require(supported(spec) and parent["module"] == SEED["parent"] and parent["build_id"] == SEED["parent_build"],
            "SUBJECT_OR_PARENT")
    require(revisions.get("mathlib") == SEED["pin"], "LOCKED_REVISION")
    refs = SEED["refs"]
    def raw(key):
        return leaf.bound(root, refs[key], retain=True, limit=leaf.MAX_JSON_BYTES)
    def obj(key):
        return leaf.strict_json(raw(key))

    manifest = obj("manifest")
    package, = [p for p in manifest["packages"] if p["name"] == "mathlib"]
    require(package["type"] == "git" and package["rev"] == SEED["pin"], "MANIFEST")
    # The ordinary paid-parent and toolchain checks pin all packages. This check also
    # runs during target revalidation at broker drain, after the request was queued.
    head, _ = leaf.file_bytes(root, root / ".lake/packages/mathlib/.git/HEAD", retain=True, limit=256)
    require(head.decode("ascii").strip() == SEED["pin"], "CURRENT_CHECKOUT")
    registry, _ = leaf.file_bytes(root, root / "docs/registry/base_certificates.jsonl", retain=True, limit=1 << 22)
    rows = registry_rows(registry)
    require([z for z in rows if z["asset_id"] == SEED["registry_row"]["asset_id"]] ==
            [SEED["registry_row"]], "REGISTERED_CERTIFICATE")
    ac = obj("acceptance")
    env = obj("environment")
    require(ac["contract_sha256"] == env["contract_sha256"] == SEED["contract"] and
            ac["snapshot_sha256"] == SEED["snapshot"] and
            ac["environment_evidence"] == {k: refs["environment"][k] for k in ("path","sha256")}, "ENVELOPE")
    historical = env["environment"]["lineage"]["graph_subject"]["historical_checked_files"]
    available = {entry["path"]: entry for entry in historical}
    require(len(available) == len(historical), "AMBIGUOUS_HISTORICAL_PATH")
    for name in ("FinitePGroups.Foundations.OmegaMho", SEED["external"]):
        require(all(available.get(refs[name + ":" + k]["path"]) == refs[name + ":" + k]
                    for k in ("source", "olean")), "HISTORICAL_SOURCE_AND_BINARY")
    for key in ("facet:Lemmas.olean", "facet:Lemmas.olean.server", "facet:Lemmas.olean.private"):
        require(available.get(refs[key]["path"]) == refs[key], "HISTORICAL_PROOF_FACET")

    for idx, edge in enumerate(SEED["edges"]):
        name, imported = edge["parent"], edge["imported"]
        code = raw(name + ":source")
        require(re.search(r"(?m)^(?:public )?import[ \t]+" + re.escape(imported) + r"[ \t]*\r?$",
                          code.decode("utf-8-sig")), "DIRECT_SOURCE_EDGE")
        info = obj(name + ":ilean")
        require(info["module"] == name and [row for row in info["directImports"] if row[0] == imported] ==
                [edge["original_import_info"]], "DIRECT_NATIVE_EDGE")
        leaf.bound(root, refs[name + ":olean"])
        if idx < 2:
            out = obj(name + ":output")
            require(out["module"] == name and out["outputs"]["ilean"]["binding"] == refs[name + ":ilean"]
                    and out["outputs"]["olean"]["binding"] == refs[name + ":olean"]
                    and out["source"] == refs[name + ":source"], "PAID_PROJECT_EDGE")
    parent_name = SEED["parent"]
    require(parent["output"] == refs[parent_name + ":output"] and parent["source"] == refs[parent_name + ":source"]
            and parent["olean"] == refs[parent_name + ":olean"], "PAID_PARENT_ORIGINAL")
    for name, digest in SEED["git_blob_sha256"].items():
        local = raw(name + ":source")
        require(hashlib.sha256(local.replace(b"\r\n", b"\n")).hexdigest() == digest, "PINNED_GIT_BLOB")
    facet_keys = (("Lemmas.olean","Lemmas.olean.server","Lemmas.olean.private"),("Lemmas.ir.sig","Lemmas.ir"))
    paths = []
    for keys in facet_keys:
        group = []
        for key in keys:
            binding = refs["facet:" + key]
            leaf.bound(root, binding)
            group.append(str(root / binding["path"]))
        paths.append(group)
    original = obj(parent_name + ":output")
    require(parent["setup"] == original["setup_snapshot"], "PAID_PARENT_SETUP")
    setup = leaf.strict_json(leaf.bound(root,parent["setup"],retain=True,limit=leaf.MAX_JSON_BYTES))
    validate_table(setup["importArts"], paths)
    reject_shadow(root, revisions)
    return proof()
