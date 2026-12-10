"""Scoped native module/argv/record contracts without execution or asset reads."""
from pathlib import Path
import build_intent_policy as intent
import theorem_tree_leaf as leaf
import fresh_artifact as fresh

_HISTORICAL_WINDOWS_READER = ("b5e4a7ffe49271cd0ceadc7a5dcfc899aab70f2c8f663389b33f581156652033", 39353)

KIND = "LEAN_FRESH_ARTIFACT"

TAG = "SCOPED_NATIVE_LEAF_V1"

MODULE = "FinitePGroups.FrontierR4.PGroupSelfUpperRestrictionWitness"

TARGET = MODULE.replace(".", "/") + ".lean"

PARENTS = ("FinitePGroups.FrontierR4.PCentralPowerLowerAssembly",
           "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction")

SOURCE = "6f53f5125ddf7ea20d17c14078a77bbaf17634d3953cdb3328ad1ee063ef9006"

SETUP = "08a24ed92136324a3f507854ee3072b8d7b5ff5b81fe78705bc7d76d6a59cd0f"

BEFORE = "e336806c71846b25dbdcfd49f48b82bb199485c4923d0d6d604ff482db8b93c7"

AFTER = "9272773a07a7a244c84c4aa8fc64ec392790aadf39f33a4f8eea50c3aa50dd93"

B1 = "B-20261119T071743Z-4a748a69"

B2 = "B-20261119T072717Z-bb786382"

RESERVE_RC = 3758096385

EVIDENCE = "work/session/R12-20261119/upper-restriction-witness"

OPTIONS = {"weak.linter.mathlibStandardSet": True, "relaxedAutoImplicit": False,
           "pp.unicode.fun": True, "maxSynthPendingDepth": 3}


def need(ok, reason):
    if not ok:
        raise ValueError("DIRECT_LEAF:" + reason)


def _module(target):
    need(intent.native_candidate(target),"UNREGISTERED_TARGET")
    return target.removesuffix(".lean").replace("/",".")


def selected(kind,target):
    return kind==KIND and intent.native_candidate(target)


def _setup_path(root, module):
    return root / ".lake/build/ir" / (module.replace(".", "/") + ".setup.json")


def _output(root, module):
    return root / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")


def _setup_map(value, module):
    need(type(value) is dict and set(value) == {"plugins", "package", "options", "name", "isModule",
                                               "importArts", "dynlibs"}, "SETUP_FIELDS")
    need(value["name"] == module and value["package"] == "FinitePGroups" and value["isModule"] is False
         and value["dynlibs"] == [] and value["plugins"] == [] and
         fresh.canonical_hash(value["options"]) == fresh.canonical_hash(OPTIONS)
         and type(value["importArts"]) is dict, "SETUP_IDENTITY")
    return value["importArts"]


def verify_setup(root, setup, parents):
    need(tuple(parents) == PARENTS, "PARENT_ORDER")
    assembled = {}
    for name in PARENTS:
        inherited = _setup_map(parents[name], name)
        need(name not in inherited and MODULE not in inherited, "SETUP_CYCLE")
        for dependency, groups in inherited.items():
            need(dependency not in assembled or assembled[dependency] == groups, "PARENT_CONFLICT")
            assembled[dependency] = groups
    for name in PARENTS:
        group = [[str(_output(root, name))]]
        need(name not in assembled or assembled[name] == group, "DIRECT_PARENT_CONFLICT")
        assembled[name] = group
    need(_setup_map(setup, MODULE) == assembled, "SETUP_NOT_EXACT_PARENT_UNION")


def _stage(root, bid,target=TARGET):
    return fresh.fresh_output_dir(root, bid) / (_module(target).replace(".", "/") + ".olean")


def command(root, bid, tools,target=TARGET):
    p = Path(tools["tools"]["lean"]["path"])
    need(p.is_absolute() and p.name.lower() in {"lean", "lean.exe"}, "PINNED_NATIVE_LEAN")
    return [str(p), target, "-o", str(_stage(root, bid,target)), "--setup", str(leaf.paths(root,bid,_module(target))[0]["setup"]), "--json"]
