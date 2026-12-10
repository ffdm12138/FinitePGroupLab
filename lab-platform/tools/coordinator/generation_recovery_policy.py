"""Fixed recovery models, source/graph policies and shared frozen generation inputs.

No filesystem, database, process or recovery execution is performed here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType

from fresh_artifact import _SHA

FULL_TREE_INPUT_PATHS = (
    "lean-toolchain", "lakefile.toml", "lake-manifest.json",
    "tools/coordinator/fresh_artifact.py", "tools/coordinator/fresh_full_tree.py",
    "tools/coordinator/build_runner.py", "tools/coordinator/builds.py",
    "tools/coordinator/core.py", "tools/coordinator/main_cli.py",
    "tools/coordinator/history_schema.py",
)


RECOVERY_KIND = "LAKE_GENERATION_RECOVERY"
RECOVERY_TAG = "LAKE_GENERATION_RECOVERY_V1"
RECOVERY_TARGET = "R7_FAILED_TREE_2094DA65_RECOVERY_V1"
RECOVERY_SCHEMA = "LOCAL_TREE_INCREMENTAL_RECOVERY_RESULT_V1"
ORIGIN_BUILD_ID = "B-20261114T160550Z-2094da65"
ORIGIN_GENERATION = "work/r7fb/4762301fdc5c7d83"
RECEIPT_ROOT = "work/r7fr"
REQUEST_ID = "BR-R7-INCREMENTAL-RECOVERY-01"
MODE = "TWO_PHASE_INCREMENTAL_REHASH"
MANIFEST_PATH = "work/session/FRONTIER-20261114-R7/main/FULL_TREE_INCREMENTAL_RECOVERY_MANIFEST_01.json"
ACCEPTANCE_PATH = "work/session/FRONTIER-20261114-R7/main/FULL_TREE_INCREMENTAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_01.json"
EXPECTED_SOURCE_SHA256 = "75651e78b8a6cbfc3a327701f6321e97a32fc7e30b35446854b991b2079d15f3"
CURRENT_INPUT_PATHS = FULL_TREE_INPUT_PATHS + (
    "tools/coordinator/generation_recovery.py", "tools/coordinator/lean_resource_lock.py",
)
CHANGED_CONTROLLER_PATHS = frozenset({
    "tools/coordinator/core.py", "tools/coordinator/main_cli.py",
    "tools/coordinator/history_schema.py", "tools/coordinator/builds.py",
    "tools/coordinator/build_runner.py",
})
# R7 names above remain historical aliases. A profile is selected from the
# admitted target; lifecycle code never switches module globals.
R9_RECOVERY_TARGET = "R9_FAILED_TREE_2094DA65_RECOVERY_V1"
R9_REQUEST_ID = "BR-R9-INCREMENTAL-RECOVERY-01"
R9_MANIFEST_PATH = "work/session/FRONTIER-20261115-R9/main/FULL_TREE_INCREMENTAL_RECOVERY_MANIFEST_01.json"
R9_ACCEPTANCE_PATH = "work/session/FRONTIER-20261115-R9/main/FULL_TREE_INCREMENTAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_01.json"
R9_CURRENT_INPUT_PATHS = CURRENT_INPUT_PATHS + (
    "tools/coordinator/interrupted_generation_recovery.py",
)


@dataclass(frozen=True)
class SourceBinding:
    path: str
    bytes: int
    sha256: str

    def binding(self) -> dict:
        return {"path": self.path, "bytes": self.bytes, "sha256": self.sha256}


@dataclass(frozen=True)
class ApprovedSourceDelta:
    source_path: str
    before: SourceBinding
    after: SourceBinding
    # Additional same-plan repairs require Main-reviewed, unchanged headers.
    # None is reserved for the two already paid historical R7 deltas.
    imports_before: tuple[str, ...] | None = None
    imports_after: tuple[str, ...] | None = None

    def binding(self) -> dict:
        return {"source_path": self.source_path,
                "before": self.before.binding(), "after": self.after.binding()}


@dataclass(frozen=True)
class RecoveryGraphPolicy:
    """Three exact immutable refs; no manifest-selected graph or approval."""
    recovered_graph_ref: SourceBinding
    graph_evidence_ref: SourceBinding
    approval_ref: SourceBinding

    def __post_init__(self):
        for ref in (self.recovered_graph_ref, self.graph_evidence_ref, self.approval_ref):
            if type(ref) is not SourceBinding or not _ref_shape(ref.binding()):
                raise ValueError("GENERATION_RECOVERY_IMMUTABLE_GRAPH_REF")

    def binding(self) -> dict:
        return {
            "recovered_paid_graph": self.recovered_graph_ref.binding(),
            "graph_evidence": self.graph_evidence_ref.binding(),
            "main_approval": self.approval_ref.binding(),
        }


@dataclass(frozen=True)
class RecoverySourcePolicy:
    expected_source_sha256: str
    expected_ref: SourceBinding
    source_deltas: tuple[ApprovedSourceDelta, ...]
    source_approval_ref: SourceBinding
    recipe_ref: SourceBinding
    import_graph_sha256: str
    approved_graph: RecoveryGraphPolicy | None = field(default=None, kw_only=True)

    def __post_init__(self):
        if self.approved_graph is None:
            return
        if (type(self.approved_graph) is not RecoveryGraphPolicy
                or type(self.source_deltas) is not tuple
                or any(type(ref) is not SourceBinding or not _ref_shape(ref.binding())
                       for ref in (self.expected_ref, self.source_approval_ref, self.recipe_ref))
                or any(type(value) is not str or not _SHA.fullmatch(value)
                       for value in (self.expected_source_sha256, self.import_graph_sha256))):
            raise ValueError("GENERATION_RECOVERY_IMMUTABLE_GRAPH_SOURCE_POLICY")
        for delta in self.source_deltas:
            if (type(delta) is not ApprovedSourceDelta or type(delta.source_path) is not str
                    or any(type(ref) is not SourceBinding or not _ref_shape(ref.binding())
                           for ref in (delta.before, delta.after))
                    or any(header is not None and (
                        type(header) is not tuple or any(type(line) is not str for line in header))
                           for header in (delta.imports_before, delta.imports_after))):
                raise ValueError("GENERATION_RECOVERY_IMMUTABLE_GRAPH_SOURCE_DELTA")

    def delta_bindings(self) -> list[dict]:
        return [delta.binding() for delta in self.source_deltas]

    def graph_source_binding(self) -> dict:
        """Detached subject of graph review, without self-referential evidence refs."""
        return {
            "expected_source_sha256": self.expected_source_sha256,
            "expected_source_vector": self.expected_ref.binding(),
            "source_deltas": [
                {**delta.binding(),
                 "imports_before": None if delta.imports_before is None else list(delta.imports_before),
                 "imports_after": None if delta.imports_after is None else list(delta.imports_after)}
                for delta in self.source_deltas],
            "source_acceptance": self.source_approval_ref.binding(),
            "current_hash_recipe_decision": self.recipe_ref.binding(),
            "import_graph_sha256": self.import_graph_sha256,
        }


@dataclass(frozen=True)
class RecoveryProfile:
    target: str
    request_id: str
    manifest_path: str
    acceptance_path: str
    input_paths: tuple[str, ...]
    native_identity_required: bool = False
    source_policy: RecoverySourcePolicy = field(kw_only=True)

    def binding(self) -> dict:
        result = {
            "schema": "LOCAL_TREE_RECOVERY_PROFILE_V1",
            "target": self.target, "request_id": self.request_id,
            "manifest_path": self.manifest_path, "acceptance_path": self.acceptance_path,
            "native_identity_required": self.native_identity_required,
        }
        if self.source_policy.approved_graph is not None:
            result["approved_graph"] = {
                **self.source_policy.approved_graph.binding(),
                "source_policy": self.source_policy.graph_source_binding(),
            }
        return result



def is_recovery_target(target: str) -> bool:
    return type(target) is str and target in _RECOVERY_PROFILES


def get_recovery_profile(target: str) -> RecoveryProfile:
    _need(is_recovery_target(target), "FIXED_TARGET_REQUIRED")
    return _RECOVERY_PROFILES[target]


_SCOPE = {
    "runtime_qualified": False, "baseline_qualified": False, "proof_kind": "NONE",
    "effective_input_qualification": "PARTIAL_NOT_BASELINE_ACCEPTANCE",
}
_MANIFEST_KEYS = frozenset({
    "schema", "target", "canonical_mode", "request_id", "origin_generation_build_id",
    "origin_generation", "origin_terminal_event_id", "historical_references", "plan",
    "expected_source_vector", "source_deltas", "old_protected_inputs",
    "current_implementation_inputs", "toolchain_identity", "source_acceptance",
    "implementation_acceptance", "current_hash_recipe_decision",
    "runtime_qualified", "baseline_qualified", "proof_kind",
})


def _need(condition, reason: str) -> None:
    if not condition:
        raise ValueError("GENERATION_RECOVERY_" + reason)


def _ref_shape(ref: dict) -> bool:
    return (type(ref) is dict and set(ref) == {"path", "bytes", "sha256"}
            and isinstance(ref["path"], str) and type(ref["bytes"]) is int
            and ref["bytes"] >= 0 and isinstance(ref["sha256"], str)
            and _SHA.fullmatch(ref["sha256"]) is not None)




# Exact immutable lineage admitted by Main SPEC02.
_HISTORY = {'failure_seal': {'path': 'work/session/FRONTIER-20261114-R7/main/FULL_TREE_NATIVE_ACTUAL_FAILURE_TERMINAL_SEAL_01.json', 'bytes': 18207, 'sha256': '73d6a4bd001ab8a039b7efbe84cc6ff64b8481b579af6d9125611b2b33bda568'}, 'derived_config': {'path': 'work/r7fb/4762301fdc5c7d83/lakefile.toml', 'bytes': 578, 'sha256': '14afd3f305e0d4dadf58ff41739a9fd9d28918837cec25e1d339cfabfab34ac3'}, 'phase_metadata': {'path': 'work/r7fb/4762301fdc5c7d83/p1.metadata.json', 'bytes': 1362, 'sha256': '5065ddebc36c233834a29cdbdd59a2d5dd872848d4cee268905cbf88e1fa9252'}, 'phase_rc': {'path': 'work/r7fb/4762301fdc5c7d83/p1.rc', 'bytes': 1, 'sha256': '6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b'}, 'phase_result': {'path': 'work/r7fb/4762301fdc5c7d83/p1.result.json', 'bytes': 13456404, 'sha256': '6bf390944799cae4b328011471768bb2b9e9c78564adc50ee712190b44ab53f2'}, 'phase_stderr': {'path': 'work/r7fb/4762301fdc5c7d83/p1.stderr', 'bytes': 206, 'sha256': 'd403bc1d7f86e5f79f6b5ee26ff4d69fc01348b0ada50b4a45c4f2d67179163d'}, 'phase_stdout': {'path': 'work/r7fb/4762301fdc5c7d83/p1.stdout', 'bytes': 4495983, 'sha256': '3e8aaf301171a91898ff6b072cc6c8647b41dc7851da08786c36331e86c51e1c'}, 'final_result': {'path': 'work/r7fb/4762301fdc5c7d83/result.json', 'bytes': 591878, 'sha256': '8b176e143ef118adf0aab21ecb84995d7b9fb5de766a137b57bf5425972fc6a4'}, 'outer_metadata': {'path': '.coord/build_exit/B-20261114T160550Z-2094da65.metadata.json', 'bytes': 413822, 'sha256': 'd57e5396f20dcffddc2a31cef826e3f5bffb97e9d9d94ae821868df026854b40'}, 'outer_rc': {'path': '.coord/build_exit/B-20261114T160550Z-2094da65.rc', 'bytes': 1, 'sha256': '6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b'}, 'outer_stderr': {'path': '.coord/build_exit/B-20261114T160550Z-2094da65.stderr', 'bytes': 0, 'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}, 'outer_stdout': {'path': '.coord/build_exit/B-20261114T160550Z-2094da65.stdout', 'bytes': 0, 'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}}
_EXPECTED_REF = {'path': 'work/session/FRONTIER-20261114-R7/failed-generation-recovery-design/R7_EXPECTED_REPAIRED_SOURCE_VECTOR_01.json', 'bytes': 167069, 'sha256': '1ab262b749064a853be37b099bc918c3b2eb697e3840abbd2b8f32f7cb3912e3'}
_SOURCE_APPROVAL_REF = {'path': 'work/session/FRONTIER-20261114-R7/main/COMPILE_PRIME_INSTANCE_REPAIR_MAIN_SOURCE_ACCEPTANCE_01.json', 'bytes': 5284, 'sha256': '0a7a530da8f6b83b98263d0e5959de634c8b3c2f44f3b14106a109e0ebcd1dd7'}
_RECIPE_REF = {'path': 'work/session/FRONTIER-20261114-R7/main/FAILED_GENERATION_RECOVERY_CURRENT_HASH_RECIPE_DECISION_02.json', 'bytes': 2260, 'sha256': 'e8be8e40f43471106005753a04f580f2c3a876af90cd1b37b68ffa4f1752d6b0'}
_OLD_INPUTS = [{'bytes': 29, 'path': 'lean-toolchain', 'sha256': 'cdbc6c372a2b37ad94430a6cec69cedfa4d36f255bfd968773fd91bf7a1746bf'}, {'bytes': 507, 'path': 'lakefile.toml', 'sha256': 'c501d8834e47eeccbf2a2ab9c5e079d35f44042b90598748670c4289c88b48a7'}, {'bytes': 3155, 'path': 'lake-manifest.json', 'sha256': 'a1b01d8d7172f3d28c9bf46750a9f0e1df611b36d4b91e552b468aa445e42702'}, {'bytes': 19641, 'path': 'tools/coordinator/fresh_artifact.py', 'sha256': '8fa65de64143710733e49fccf99b9dbf766db47a4dc6f007fae367202423b168'}, {'bytes': 34362, 'path': 'tools/coordinator/fresh_full_tree.py', 'sha256': 'e7f3987e1dd536030ca7112ccc1d7a2ecc8a409359b50689299a0be9a95d022f'}, {'bytes': 26271, 'path': 'tools/coordinator/build_runner.py', 'sha256': '811b6e79ba46955104542b7399f7a36901ea38a139e15caa4e8c0455e055ebf7'}, {'bytes': 166301, 'path': 'tools/coordinator/builds.py', 'sha256': '7dfef5944103327b9980a9dd076b4cc2cc29969a4102c411a875eee2d9c23cb6'}, {'bytes': 58094, 'path': 'tools/coordinator/core.py', 'sha256': '0472a22ce93ca0de36b87e1b15928674181552fe26dea37a3f796c4abe7e176d'}, {'bytes': 33830, 'path': 'tools/coordinator/main_cli.py', 'sha256': '61e82be72ac4f337e7a300e9dbe675351036fb3c321970c9419a992fb3d7374d'}, {'bytes': 10523, 'path': 'tools/coordinator/history_schema.py', 'sha256': 'f141c53fea653cf096409ff6a02c9d51acbef9cb67fa1ff4095da15c34fa7ee3'}]
_PLAN_REF = {'path': 'work/session/FRONTIER-20261113-R6/asset-l2-qualification/QUALIFIED_BASELINE_PLAN_01.json', 'bytes': 2796449, 'sha256': 'ae98f517f9c5bf54152526d9630889050ef218fead7475cdfa850866815ca882'}
_TOOLS = {'pinned': 'leanprover/lean4:v4.34.0-rc1', 'tools': {'lake': {'bytes': 87552, 'path': 'C:\\Users\\Example\\.elan\\toolchains\\leanprover--lean4---v4.34.0-rc1\\bin\\lake.exe', 'sha256': 'f9bec98ac74d694a20a4503a9589038cc9f692126b11999fcc23835232009096'}, 'lean': {'bytes': 83456, 'path': 'C:\\Users\\Example\\.elan\\toolchains\\leanprover--lean4---v4.34.0-rc1\\bin\\lean.exe', 'sha256': '12f2fa14016363697cdb4506439756bbd1bdff86bbe0e762c31445a11f9f58fa'}}}
_SOURCE_DELTAS = [{'source_path': 'FinitePGroups/Preliminaries/Lemma1xBodies.lean', 'before': {'path': 'FinitePGroups/Preliminaries/Lemma1xBodies.lean', 'bytes': 5730, 'sha256': 'b56f574c98625e7d7d8067748725f8edbddee03ff6ca0898fa0ea8d7c88cce72'}, 'after': {'path': 'FinitePGroups/Preliminaries/Lemma1xBodies.lean', 'bytes': 6029, 'sha256': '2a16ea618e3f63133e3b863c91d054ef31c7346a2a119dbeadb4727edced9033'}}, {'source_path': 'FinitePGroups/Preliminaries/T311PairwiseInvariants.lean', 'before': {'path': 'FinitePGroups/Preliminaries/T311PairwiseInvariants.lean', 'bytes': 30922, 'sha256': '8939c9c486f8eac179585d17a4bf0433eddc72dde9028d8a335e9ef31b364b65'}, 'after': {'path': 'FinitePGroups/Preliminaries/T311PairwiseInvariants.lean', 'bytes': 30967, 'sha256': 'ce9d1710683ec78ebd8e49700a8fe44e3d797484f21aa81c082a9e9dc94762c3'}}]
_LOCK_HELPER_REF = {'path': 'tools/coordinator/lean_resource_lock.py', 'bytes': 9902, 'sha256': '8806f808d9b289d3655c6c7c7d6babb387a974c260f90d9c5bc73171b89607b3'}


# The mutable historical aliases above remain reader compatibility values;
# active profiles own recursively immutable copies, never mutable module state.
_LEGACY_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256=EXPECTED_SOURCE_SHA256,
    expected_ref=SourceBinding(**_EXPECTED_REF),
    source_deltas=tuple(ApprovedSourceDelta(
        item["source_path"], SourceBinding(**item["before"]), SourceBinding(**item["after"]))
        for item in _SOURCE_DELTAS),
    source_approval_ref=SourceBinding(**_SOURCE_APPROVAL_REF),
    recipe_ref=SourceBinding(**_RECIPE_REF),
    import_graph_sha256="bbf108f0cef83a9c5ffc102c8510a9c0cbf1a8ed89782cbfe8b40f5a7cc3e620",
)
# Distinct repaired-source profile. All refs below are frozen actual artifacts.
R9_REPAIRED_RECOVERY_TARGET = 'R9_REPAIRED_TREE_2094DA65_RECOVERY_V2'
R9_REPAIRED_REQUEST_ID = 'BR-R9-REPAIRED-TREE-RECOVERY-02'
R9_REPAIRED_MANIFEST_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_REPAIRED_RECOVERY_MANIFEST_02.json'
R9_REPAIRED_ACCEPTANCE_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_REPAIRED_RECOVERY_IMPLEMENTATION_ACCEPTANCE_02.json'
_R9_REPAIRED_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256='5a2723fe76859b26a2bcc51bd9dd9c875f29d11aaaae49497fab4907d7b41133',
    expected_ref=SourceBinding('work/session/FRONTIER-20261115-R9/source-profile-integration/final/v1/EXPECTED_REPAIRED_SOURCE_VECTOR_02.json', 166408, '22a3dfb42b562044614d5e8711e22ab11258dad72a759c7704545464c5c9c1bc'),
    source_deltas=_LEGACY_SOURCE_POLICY.source_deltas + (
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussArithFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussArithFibres.lean', 837, '3281f9aff5e2bfa09083d0c9f082bc12e9dccc8ceb80e5a970a9a88792083ed7'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussArithFibres.lean', 951, 'ad3e32c38e96e9f5d17d65cee9e15fc9710171d153326f788eeb4d3f5187baae'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussHighFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussHighFibres.lean', 6354, '891651a1903fd0691fbc9dcdc0814352a63f8a40d033b8ba7ff8ece33128e091'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussHighFibres.lean', 6334, '4d7c55653e1b78379c4f734114fab1863f3069eb85e0cfc78ea4a1f799302420'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussMoreFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussMoreFibres.lean', 5871, 'd2c6e2fe50ae195861bcf5098b13839b9af2658278712dae515da0fd9bd55339'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussMoreFibres.lean', 5884, '6b3b94ed9dbf26744dd2d34be0c502ea6db4b2b713209461a099dcc34bb9827a'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L316AutFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L316AutFibres.lean', 4406, 'e8b26da3c8051e03b332cfb01155a0041c6d9a2b498050e1c4fd05ad92b69e3d'),
            SourceBinding('FinitePGroups/Preliminaries/L316AutFibres.lean', 4324, 'd570ef0db59cc79d713e8e998a3e6319b1ed50cdfb0e7a294eaa13451e52cf35'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycOmega1', 'import FinitePGroups.Foundations.MetaCycU2', 'import FinitePGroups.Foundations.MetaCycOmega1Reverse'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycOmega1', 'import FinitePGroups.Foundations.MetaCycU2', 'import FinitePGroups.Foundations.MetaCycOmega1Reverse')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L217CorrectedFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L217CorrectedFibres.lean', 10108, 'c5e85dee3899c35235d0a2d60adf41a9bd2d7b3701921323abb739cdae591e0b'),
            SourceBinding('FinitePGroups/Preliminaries/L217CorrectedFibres.lean', 10158, 'e4ef25af71b09ab1800e968c895ca0576a026b5c0ae933d724cb753feb0181be'),
            ('import FinitePGroups.Preliminaries.Lemma217', 'import FinitePGroups.Preliminaries.Lemma217Slice'),
            ('import FinitePGroups.Preliminaries.Lemma217', 'import FinitePGroups.Preliminaries.Lemma217Slice')),
        ApprovedSourceDelta(
            'FinitePGroups/Literature/LF01/GammaFrattiniProper.lean',
            SourceBinding('FinitePGroups/Literature/LF01/GammaFrattiniProper.lean', 901, '4b1b26ce9e72ad5c1e8362ec7db3d4c135a9d3930aaf93641993b69fb1a88f31'),
            SourceBinding('FinitePGroups/Literature/LF01/GammaFrattiniProper.lean', 899, 'e4e7a19c31f7b23a7eed042ce278ea7f7fee346154230250588fa38f679f1e4c'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D27DualFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D27DualFibres.lean', 10185, 'd176ac33a6bf9080912b2fdd53044badf6d525ea8d8b84cc693485b241e2f5b5'),
            SourceBinding('FinitePGroups/Preliminaries/D27DualFibres.lean', 10117, 'b27482898acb8208f149d4c89a51434082b0ffe6f749fa3ee0bbb0112dab8d44'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice', 'import FinitePGroups.Preliminaries.Def27SourceInterface'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice', 'import FinitePGroups.Preliminaries.Def27SourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D27SemanticClosure.lean',
            SourceBinding('FinitePGroups/Preliminaries/D27SemanticClosure.lean', 9094, '9862b4ad693de624e0594bd82127f2917a351a6526dd61ea06b31b33ad19fbcd'),
            SourceBinding('FinitePGroups/Preliminaries/D27SemanticClosure.lean', 8950, '55fb53f30ed8c35774bfd695e2652ad7522e365cb352ba65217c137d7ba3025b'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussGeneralRank.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussGeneralRank.lean', 5983, '43176456c785a1c20a236495e3ae265ed6a6bad55431eb65a1ee863df20160bd'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussGeneralRank.lean', 5697, 'b0488365db1b2c87562b1afc27903c6f1ac761c245dd60ae81feafd91bc3382c'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral', 'import FinitePGroups.Preliminaries.L213Kulakoff'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral', 'import FinitePGroups.Preliminaries.L213Kulakoff')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussPowFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussPowFibres.lean', 6103, '14c95bbdc3ec9d2aaf93d9ab3f3e289be0b0e2b612aa078f35ab7baf5e3e2508'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussPowFibres.lean', 5658, '1a1e5bcebdf95964b67c6e3bf270e071044c901d726474cd95a3efe97eec73e5'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussTailFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussTailFibres.lean', 8022, '71d335b0c61a0e59e0344509e4a54422365fdde250a5f2053d6c79acfefc1574'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussTailFibres.lean', 8085, 'b0431f261e1bf7259a90173f11c953aa045f5007b652b9ea8e6e30715339b3d8'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L213GaussWideFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L213GaussWideFibres.lean', 11203, '80beecec45f78bc0bf6f8dd5ba033b5469c96f3db628b5bba45d8e5d04338c99'),
            SourceBinding('FinitePGroups/Preliminaries/L213GaussWideFibres.lean', 11385, '2312231cc9e5bf369513ed237d3a71f92c33c764006f345d9d73b7cf86a5ccb9'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.GaussGeomSumGeneral')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L314JlFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L314JlFibres.lean', 5558, '651aa8a234bf19ebe7da08e18e8264c0e4872d49d226e1a3cc40a7efcd96072d'),
            SourceBinding('FinitePGroups/Preliminaries/L314JlFibres.lean', 5632, '07aac0ca3df78c009bb91dc6c1d4f3821cd6c7e411e2cf8978ab3913f844bc40'),
            ('import Mathlib',),
            ('import Mathlib',)),
        ApprovedSourceDelta(
            'FinitePGroups/Literature/LF01/DerivedModGamma3.lean',
            SourceBinding('FinitePGroups/Literature/LF01/DerivedModGamma3.lean', 852, '6ed8ebfd010db6351a3d2dccf3849af2dc6bc8b38c6b6a8fb28fecf654115be0'),
            SourceBinding('FinitePGroups/Literature/LF01/DerivedModGamma3.lean', 850, '9ff9dbc9197f0bdc1c6ed1c956bade482fbfb60e81120210f76e1d5fc8ffa43d'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting')),
        ApprovedSourceDelta(
            'FinitePGroups/Literature/LF01/SubgroupClosure.lean',
            SourceBinding('FinitePGroups/Literature/LF01/SubgroupClosure.lean', 703, 'e2428ec0a7f07548b1049100d76abb1196df8b5f14edbf91ae7206b9a0155d72'),
            SourceBinding('FinitePGroups/Literature/LF01/SubgroupClosure.lean', 710, '07c7ca8ef14ef6e7b86b97a768389ed3dced8eb06b12fe549c9a1dec5220f24e'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BlackburnLifting')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D21MetacyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 7767, '749687b58d87d119893f01ba61d581f02028115ee4c923536072e94c89eeba7e'),
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 7353, '5b8f557bc5577caa5421c0fd2a9a68e2d77d60176ead57e7cf44d9c368ccd77e'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D22D23D24Fibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D22D23D24Fibres.lean', 7157, 'c74ef24f8aae51c4d9dd63696aed92b184f41afb27efe417b41229163a16e5e7'),
            SourceBinding('FinitePGroups/Preliminaries/D22D23D24Fibres.lean', 6723, '4b987f340fd87e3c2fd39bac9cc95647da9b5634732d1f8bec0fea85cd12007e'),
            ('import FinitePGroups.Preliminaries.Def22Production', 'import FinitePGroups.Preliminaries.Def2324Production', 'import FinitePGroups.Preliminaries.Lemma216', 'import FinitePGroups.Foundations.RegularPGroup'),
            ('import FinitePGroups.Preliminaries.Def22Production', 'import FinitePGroups.Preliminaries.Def2324Production', 'import FinitePGroups.Preliminaries.Lemma216', 'import FinitePGroups.Foundations.RegularPGroup')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D23D24RegularFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D23D24RegularFibres.lean', 5001, 'd68fcd2f909177ade4150f9d2676027b01a9b574e66792ebfbeab80ad7de9369'),
            SourceBinding('FinitePGroups/Preliminaries/D23D24RegularFibres.lean', 4886, 'dfe5ad9c4fc1ccbe39011d15a26b61578b19089eeb1adb1c07f802a44c94cb7e'),
            ('import Mathlib', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216'),
            ('import Mathlib', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216', 'import FinitePGroups.Preliminaries.Def2324Production')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean', 9124, '634f700a33a2e7658af8611b19713734c9dc28873a55f926eddb35b68ab7118e'),
            SourceBinding('FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean', 8570, '74ce2272b164a3755792f61f6e14b3f2a019668da7b74c13110a293d6084c132'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.D2bDerivedSlice'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.D2bDerivedSlice')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D27TypeInvariantGate.lean',
            SourceBinding('FinitePGroups/Preliminaries/D27TypeInvariantGate.lean', 7241, 'f103522c082ac798c84a8fcfa9eff969c33d59ca66baa78f2ac0fd78f38030ef'),
            SourceBinding('FinitePGroups/Preliminaries/D27TypeInvariantGate.lean', 7153, '8f1507cf7de9e24628b162e2496c1f42e31bd5b2494589681d2814fd6f93ff7d'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D2xDerivedSlice.lean',
            SourceBinding('FinitePGroups/Preliminaries/D2xDerivedSlice.lean', 5824, 'c1c9d257705aeb8bb9a524dd87481cb47fa7d3e32a64e5f787112a0245a124ca'),
            SourceBinding('FinitePGroups/Preliminaries/D2xDerivedSlice.lean', 4705, 'eb161b6654c6649919570826706964d7e53eaca528f2b8468edea526df4bb0b0'),
            ('import FinitePGroups.Preliminaries.Def22Production', 'import FinitePGroups.Preliminaries.Def2324Production', 'import FinitePGroups.Preliminaries.Def27Production'),
            ('import FinitePGroups.Preliminaries.Def22Production', 'import FinitePGroups.Preliminaries.Def2324Production', 'import FinitePGroups.Preliminaries.Def27Production')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L214CyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L214CyclicFibres.lean', 2662, '3a8ea6f1b0edcbf38d427ab10e35e6760f3dda6c2ba41c5fb0fe989f61fdc014'),
            SourceBinding('FinitePGroups/Preliminaries/L214CyclicFibres.lean', 3263, '3ee3d98d7cc09f05b124bea59f0d54162606bdf23f1f24ac69bd23adc3897368'),
            ('import FinitePGroups.Preliminaries.Lemma214SourceInterface',),
            ('import FinitePGroups.Preliminaries.Lemma214SourceInterface',)),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L215SemiregularFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L215SemiregularFibres.lean', 6428, 'be6de9ee4d87c57d169be259d499b54670e71ce343d47ab072bd4586713ea036'),
            SourceBinding('FinitePGroups/Preliminaries/L215SemiregularFibres.lean', 6298, '4eba318e2a7fdf5d9a677a1b02666687231a6afdd0cee851fe6fcc3e45bc52ae'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Foundations.MetaCycPAbelian', 'import FinitePGroups.Preliminaries.Lemma215SourceInterface'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Foundations.MetaCycPAbelian', 'import FinitePGroups.Preliminaries.Lemma215SourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L217RegularPowFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L217RegularPowFibres.lean', 6938, '5f1f5cccd600236a3637d04916217ff2c09b7f2429c23db2e6b7e9c81fed3a6f'),
            SourceBinding('FinitePGroups/Preliminaries/L217RegularPowFibres.lean', 6985, '4ed503cb803dc41ac45961b389d46698311fdbd3ec6ce832abd0b612f9ae5160'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Preliminaries.Lemma217'),
            ('import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Preliminaries.Lemma217')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean', 10762, 'e1a2648fb1f9d06a36f1b1a7f6a779037c9fd56f42974bc2e0db5b26cfce09aa'),
            SourceBinding('FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean', 9330, '679313cd016cc38d26ec074f2c7d046eb9624777e2da9383099d7f0bfa3e40cc'),
            ('import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycCard'),
            ('import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycCard')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean', 6989, 'cf27b7499d400e25750da6df76f8442403f26e65915b3398fe12823a5848fda9'),
            SourceBinding('FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean', 7088, '231831e80530e49db5e3dcc0884441693d6a941f890f718334714e687c9bd072'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma28'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma28')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L29CyclicExtFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L29CyclicExtFibres.lean', 6447, '527531297b091c23f6e32c1f8a13ac8cddc47d2b3f576aaf8db80d4b6d45396e'),
            SourceBinding('FinitePGroups/Preliminaries/L29CyclicExtFibres.lean', 6051, '42db27d97b3a6487e28372200d31e7986dd4dfe8d0eda8ac93d454754bca0516'),
            ('import FinitePGroups.Preliminaries.CyclicExtAbstract',),
            ('import FinitePGroups.Preliminaries.CyclicExtAbstract',)),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L29CyclicTransportFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L29CyclicTransportFibres.lean', 9471, 'ce6b6875762fe147961b80b3f6601e3e5bde9e0ae51444bc1fe09bf680b96dbb'),
            SourceBinding('FinitePGroups/Preliminaries/L29CyclicTransportFibres.lean', 11845, '373613d00d7215c5ab7bb3f02aa8eaae3a47c0c4f0d5c996ef0fa0b5c792fe6a'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.CyclicExtAbstract'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.CyclicExtAbstract')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/ClassLtPRegularExtra.lean',
            SourceBinding('FinitePGroups/Preliminaries/ClassLtPRegularExtra.lean', 5908, 'ee422b69112e718ea39e3b142db53484a088b9a3d808a65d6a88c05160d25cb1'),
            SourceBinding('FinitePGroups/Preliminaries/ClassLtPRegularExtra.lean', 5868, '47fd78382b7495bdfc98dfc3bd390409e9239703bc55c7daf591faa902c942cf'),
            ('import FinitePGroups.Preliminaries.ClassLtPRegular',),
            ('import FinitePGroups.Preliminaries.ClassLtPRegular',)),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L216ChainTelescope.lean',
            SourceBinding('FinitePGroups/Preliminaries/L216ChainTelescope.lean', 26666, '31e8239c8f9cdb3947b5c92a58da97663c6b1c14447aa830c517f6bc7bf7a2d0'),
            SourceBinding('FinitePGroups/Preliminaries/L216ChainTelescope.lean', 26533, 'a6b270e3f2c6305b002043733a7d4da45d7aa82569395dd4d789ddeda5ab5e85'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216GeneralISourceInterface', 'import FinitePGroups.Preliminaries.Mann5217GeneralITransport', 'import FinitePGroups.Preliminaries.ClassLtPRegular'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216GeneralISourceInterface', 'import FinitePGroups.Preliminaries.Mann5217GeneralITransport', 'import FinitePGroups.Preliminaries.ClassLtPRegular')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L216HallBasisFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L216HallBasisFibres.lean', 8825, '682a4e20417bd36805709c22b4ffac18f0ecfb9ee473493db167127fb1bba598'),
            SourceBinding('FinitePGroups/Preliminaries/L216HallBasisFibres.lean', 6213, 'b0de90ba26c38c1ec523601bb5c4b10b575e154950713bce88e272ffe530a95f'),
            ('import FinitePGroups.Preliminaries.Lemma216RegularLiftSourceInterface', 'import FinitePGroups.Preliminaries.HallPetrescoAt3Bridge'),
            ('import FinitePGroups.Preliminaries.Lemma216RegularLiftSourceInterface', 'import FinitePGroups.Preliminaries.HallPetrescoAt3Bridge')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L216OmegaBoundFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L216OmegaBoundFibres.lean', 9259, 'f267d23215b5104281ddca281eacedf79e596026a53a22d32a57051ac736fba4'),
            SourceBinding('FinitePGroups/Preliminaries/L216OmegaBoundFibres.lean', 8772, 'e3efff9d10a171d4c1064900aecb8d9b0d819c3a9bc92ff93c19dce7b02f9e4d'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216', 'import FinitePGroups.Preliminaries.Lemma216SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional', 'import FinitePGroups.Preliminaries.Lemma216GeneralISourceInterface', 'import FinitePGroups.Preliminaries.Mann5217GeneralITransport'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216', 'import FinitePGroups.Preliminaries.Lemma216SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional', 'import FinitePGroups.Preliminaries.Lemma216GeneralISourceInterface', 'import FinitePGroups.Preliminaries.Mann5217GeneralITransport')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L216PetrescoFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L216PetrescoFibres.lean', 7027, 'b4b509acadaa1d81ba416551bd2dcd07faef21ec20931d6538842c5ac4d0502c'),
            SourceBinding('FinitePGroups/Preliminaries/L216PetrescoFibres.lean', 7069, '9714cb427e794f93403274cee508645e1d1b3005a61922e206b9ae60c43fc825'),
            ('import FinitePGroups.Preliminaries.Lemma216RegularLiftSourceInterface', 'import FinitePGroups.Preliminaries.HallPetrescoAt3Bridge'),
            ('import FinitePGroups.Preliminaries.Lemma216RegularLiftSourceInterface', 'import FinitePGroups.Preliminaries.HallPetrescoAt3Bridge')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 7491, '581247c7f4eadebcee0a443938b79348d64c9b82479cd9862cd12267770cce76'),
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8053, 'edc409e07d59b7b4e984b6b08d8f40cf575c9848ff5d9678e7f697d9d67f2a8c'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219HomOrderFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 12249, '31ffda4e9aa1a4a8a01fe147dbb6d7a6c922c5e88c085a349c674d82dde45611'),
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11570, 'ee7ee760fe24907896b1d5678a4b9f3a195ad90155c8d7d6130cc247db7e0f28'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219UnitsSylow.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylow.lean', 13721, '16190073a8e99570f3bf95a0cbfc8bf545a32c222d4621e4b009fc3068f796a5'),
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylow.lean', 10968, 'd7ddfd223a8b5422e9bd953c3aaf7f07ccb01a65bb26def86cea8e8e24a970e2'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean', 8189, 'dc8607c2f24ac667d9d244cd8df9a3cd8937e88a56e63c5e46e6c54da1f87242'),
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean', 7533, '2fe3b8b26afbb67815d9b9911f9e5fab60d7cbb9609e6257ef26f435a95cf348'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean', 12282, '64f8dab96c33641134c4a1383f371aa850b0bba2a76fe94e63406b632bd693af'),
            SourceBinding('FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean', 12537, '54d3475fe0f4da04c25d7e2df455ad334e3e3c6b5602c0d9957fefd6a7e9cb2b'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma216'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma216')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/Lemma33ConjectureL216.lean',
            SourceBinding('FinitePGroups/Preliminaries/Lemma33ConjectureL216.lean', 6750, '423ce83725f2ff41997dd1f18defb4495e7280f62776f176979617bd8d846119'),
            SourceBinding('FinitePGroups/Preliminaries/Lemma33ConjectureL216.lean', 6722, '004a6fdaf7133741a5ef22ba387f68b57991ed54b2b996d31066e79c88e9b5b5'),
            ('import FinitePGroups.Preliminaries.Lemma33SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional', 'import FinitePGroups.Preliminaries.ClassLtPRegular', 'import FinitePGroups.Preliminaries.Lemma216Reduction'),
            ('import FinitePGroups.Preliminaries.Lemma33SourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional', 'import FinitePGroups.Preliminaries.ClassLtPRegular', 'import FinitePGroups.Preliminaries.Lemma216Reduction')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/P221CommutatorProduct.lean',
            SourceBinding('FinitePGroups/Preliminaries/P221CommutatorProduct.lean', 3345, '2bce575f3382d080a28394b9e2af6baa0a2003d32d172bbe364d8ac2abf486cc'),
            SourceBinding('FinitePGroups/Preliminaries/P221CommutatorProduct.lean', 2102, 'cfc0c7697a8be1759341dd85e7851ccc7fe8a0d555b6a392e7442f2d60daf821'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Preliminaries.Prop221DoubleBinomial')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean',
            SourceBinding('FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean', 22839, '9e8a3ec8f797aaf36de80529d2c66df553d9e79e9be358dae4e4612613606fb5'),
            SourceBinding('FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean', 22557, '11994468b107ef443b29e9134153a758addd724dab8e06c78f85bbad341323bb'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Lemma32RankTwoOrderStructure', 'import FinitePGroups.Preliminaries.Lemma32FibresPGuardedSourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Lemma32RankTwoOrderStructure', 'import FinitePGroups.Preliminaries.Lemma32FibresPGuardedSourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L31RankBoundedFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L31RankBoundedFibres.lean', 6922, 'b807f3a103e18bc4305d133b65891927b95346e82e4d3f41d5c75d40efeff43d'),
            SourceBinding('FinitePGroups/Preliminaries/L31RankBoundedFibres.lean', 4271, 'a5dbffa79a4618d5cb0250e1a8959e47922151b3ec98a512dcfcf34c405635a2'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1', 'import FinitePGroups.Foundations.Metacyclic'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1', 'import FinitePGroups.Foundations.Metacyclic')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L32CardFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L32CardFibres.lean', 6725, '5f81207fc05b94317a34dd85a1712a848a6a94f20c1960d7eb626a3cf17bd65a'),
            SourceBinding('FinitePGroups/Preliminaries/L32CardFibres.lean', 5942, '6a89e22f16ba7fc740985e48775ec99c223b2467557c4ac730e87647588a9f50'),
            ('import FinitePGroups.Preliminaries.Lemma32ExponentSourceInterface',),
            ('import FinitePGroups.Preliminaries.Lemma32ExponentSourceInterface',)),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L32SubCardFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L32SubCardFibres.lean', 10140, '8f3874f7206f6e80a57ab535e9cfcaa30a5d2aa41304e30c6335afd907c439ee'),
            SourceBinding('FinitePGroups/Preliminaries/L32SubCardFibres.lean', 10046, 'b99365c194b5de62bd724d969f8f9ec44390146dc7d8e4283a830f098b61c087'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L28GapAttack'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L28GapAttack')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L33ClassLeThreeFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L33ClassLeThreeFibres.lean', 18687, '7960b639dc9d22b62a43305796e0a750603760caa215ee86ff0d6ce2584623f4'),
            SourceBinding('FinitePGroups/Preliminaries/L33ClassLeThreeFibres.lean', 18702, '99cce553529230b05932cec3cda2fc294bf392dfb3a14ab360e796964c9762a7'),
            ('import Mathlib', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma33SourceInterface', 'import FinitePGroups.Preliminaries.L33RegularChainSlice', 'import FinitePGroups.Preliminaries.L33HallNilpotencyAssembly'),
            ('import Mathlib', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma33SourceInterface', 'import FinitePGroups.Preliminaries.L33RegularChainSlice', 'import FinitePGroups.Preliminaries.L33HallNilpotencyAssembly')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L33MHoIndexAssembly.lean',
            SourceBinding('FinitePGroups/Preliminaries/L33MHoIndexAssembly.lean', 7795, 'b006f430f64ba7a90fee8987421dc35b573d05f87212ba81817f5430d0cb71b5'),
            SourceBinding('FinitePGroups/Preliminaries/L33MHoIndexAssembly.lean', 7828, '94a1e6a053be70a383aaf0f47e0502f39716b171e97b84a7838d27952c052695'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Preliminaries.Lemma212OmegaSourceInterface', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.Lemma33SourceInterface'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Preliminaries.Lemma212OmegaSourceInterface', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.Lemma33SourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/T37Case2CertificateFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/T37Case2CertificateFibres.lean', 8055, 'c91663b60c151b4fb5266ba6d3db5546cc2ffe54b71076b62e98c4d1a613b912'),
            SourceBinding('FinitePGroups/Preliminaries/T37Case2CertificateFibres.lean', 8105, '4510604afa9b496c054eb30c8e2e418e543dee4352d7a500e47cd653f0c353de'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2', 'import FinitePGroups.Preliminaries.T37Case2SourceInterface'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2', 'import FinitePGroups.Preliminaries.T37Case2SourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/T37Case2Fibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/T37Case2Fibres.lean', 7425, 'fe5fa7ee126faf57901095acf9a17200ab7fbd035163e1acbe25e71a49403043'),
            SourceBinding('FinitePGroups/Preliminaries/T37Case2Fibres.lean', 7422, 'c9824e42fbfc2a5299f721421d597a3fef3aa66fd9760de85e1506f88647687c'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2', 'import FinitePGroups.Preliminaries.T37Case2SourceInterface'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2', 'import FinitePGroups.Preliminaries.T37Case2SourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/T37InnerAbelianFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/T37InnerAbelianFibres.lean', 10326, '9e037d8e75ac22c1ab766ebdd1aad3f1acd27cb514065740dc9e96aba4eb905f'),
            SourceBinding('FinitePGroups/Preliminaries/T37InnerAbelianFibres.lean', 10841, '62ec341b09ffa0b2e4bbe6dcbe634bbf15001a2c8ab17a67b88d4f447c579e7c'),
            ('import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma210', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2'),
            ('import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma210', 'import FinitePGroups.Preliminaries.Case2Wen1Input', 'import FinitePGroups.Preliminaries.Case2Wen1InputFromDerivedP2')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/ChapterOneSourceFibres.lean',
            SourceBinding('FinitePGroups/Thesis/ChapterOneSourceFibres.lean', 14271, '14846962692b5afd394b8e75d84ba8e0d3a44ec72d97b252a5494c9b74028643'),
            SourceBinding('FinitePGroups/Thesis/ChapterOneSourceFibres.lean', 14440, 'b02feacdbaa5ab9f51490731f9a20b92f6c607c989893a7dd028900086f95d7c'),
            ('import FinitePGroups.Thesis.ChapterOneSourceInterface', 'import FinitePGroups.Foundations.MetaCycGeneralUOrder', 'import FinitePGroups.Thesis.T313CarrierIdentification'),
            ('import FinitePGroups.Thesis.ChapterOneSourceInterface', 'import FinitePGroups.Foundations.MetaCycGeneralUOrder', 'import FinitePGroups.Thesis.T313CarrierIdentification')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T311FamilyGuards.lean',
            SourceBinding('FinitePGroups/Thesis/T311FamilyGuards.lean', 11176, '7da7ecbc46d67d203e58ac89450f0a489160c0b489d2196a637e0c1063957581'),
            SourceBinding('FinitePGroups/Thesis/T311FamilyGuards.lean', 11187, '11b741a0c6169f889bb787ee96237e5594ff780d9ffc8d129351d977d3d118fc'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.Family311NonEmptyIV')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T311FamilyNonEmptyWave.lean',
            SourceBinding('FinitePGroups/Thesis/T311FamilyNonEmptyWave.lean', 15204, 'abb977190539888d9b732c387fd1437737271004dd5e7b1203ff25c70bf3d1b8'),
            SourceBinding('FinitePGroups/Thesis/T311FamilyNonEmptyWave.lean', 15685, 'f1cb29a1365d66f6b4783f801072e74bdabe1dab464975989f0b7b8ea035aaed'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyIIK1', 'import FinitePGroups.Thesis.Family311NonEmptyIIKNu', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyIK1', 'import FinitePGroups.Thesis.Family311NonEmptyIL1', 'import FinitePGroups.Thesis.Family311NonEmptyIV', 'import FinitePGroups.Thesis.Family311NonEmptyIVK1', 'import FinitePGroups.Thesis.Family311NonEmptyIVK1L1', 'import FinitePGroups.Thesis.Family311NonEmptyIVL1', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyVK1', 'import FinitePGroups.Thesis.Family311NonEmptyVKNu', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVIK0L', 'import FinitePGroups.Thesis.Family311NonEmptyVIK0L1', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1L', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1L1', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIIJ1', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L1', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L0', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L1'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyIIK1', 'import FinitePGroups.Thesis.Family311NonEmptyIIKNu', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyIK1', 'import FinitePGroups.Thesis.Family311NonEmptyIL1', 'import FinitePGroups.Thesis.Family311NonEmptyIV', 'import FinitePGroups.Thesis.Family311NonEmptyIVK1', 'import FinitePGroups.Thesis.Family311NonEmptyIVK1L1', 'import FinitePGroups.Thesis.Family311NonEmptyIVL1', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyVK1', 'import FinitePGroups.Thesis.Family311NonEmptyVKNu', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVIK0L', 'import FinitePGroups.Thesis.Family311NonEmptyVIK0L1', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1L', 'import FinitePGroups.Thesis.Family311NonEmptyVIK1L1', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIIJ1', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L1', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L0', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L1')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T311FamilyVIItoIX.lean',
            SourceBinding('FinitePGroups/Thesis/T311FamilyVIItoIX.lean', 7812, '52b70bdbcf9a03b047537eaad80c67e85b33db8a91886ef7f264b8ff37a348d1'),
            SourceBinding('FinitePGroups/Thesis/T311FamilyVIItoIX.lean', 7426, 'aea06b8f215122b8eb833bc837da016b9e86297fd90c8840320bd73bde47ccd6'),
            ('import Mathlib', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIIJ1', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L1', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L0', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L1'),
            ('import Mathlib', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIIJ1', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ0L1', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L0', 'import FinitePGroups.Thesis.Family311NonEmptyIXJ1L1')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T315GuardFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T315GuardFibres.lean', 14589, '205588e0eabc305d778a6f764b453a4d80c28cc6c7ebcbfcbd430284852fc2cb'),
            SourceBinding('FinitePGroups/Thesis/T315GuardFibres.lean', 14763, '4765ec50e551cc15b74f2b836660bdac5ef87166f06a5ec4b9f4ebc32156f938'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T315Families', 'import FinitePGroups.Thesis.T315ClassificationCover', 'import FinitePGroups.Thesis.T3xxCoverSlice', 'import FinitePGroups.Thesis.T315GuardCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T315Families', 'import FinitePGroups.Thesis.T315ClassificationCover', 'import FinitePGroups.Thesis.T3xxCoverSlice', 'import FinitePGroups.Thesis.T315GuardCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T315QnrFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T315QnrFibres.lean', 4348, '2ce3a18ac3cb864d41782932f91835434d14243710ec78d98220818d3cf9fb59'),
            SourceBinding('FinitePGroups/Thesis/T315QnrFibres.lean', 4387, '5420b21ddb7d0cea5039cd374374a3bb7e84417435bfb89731943f6fd0cfbbd2'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.T315GuardCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.T315GuardCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317FamilyWave.lean',
            SourceBinding('FinitePGroups/Thesis/T317FamilyWave.lean', 27377, '54797a3021d746e99a1cf4a0b1d9b16badda8e88cb087d71352708cf9c65fe36'),
            SourceBinding('FinitePGroups/Thesis/T317FamilyWave.lean', 27699, 'fbc8beea389b365867e178483ca680f7d0c049d35c0c8bf70627acbc6718be60'),
            ('import Mathlib', 'import Mathlib.GroupTheory.SemidirectProduct', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.Family311NonEmptyII'),
            ('import Mathlib', 'import Mathlib.GroupTheory.SemidirectProduct', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.Family311NonEmptyII')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317GuardCover.lean',
            SourceBinding('FinitePGroups/Thesis/T317GuardCover.lean', 4387, '2f8acb38fe7390b99e3b8ed86c52e6f4255eb72cd42511048d0d7fdb96920d0a'),
            SourceBinding('FinitePGroups/Thesis/T317GuardCover.lean', 4417, '574351532db7c07bb7f5d0894603ed6b055d56aed1f349cd393791f694f67fc3'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317GuardFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T317GuardFibres.lean', 13377, 'b951066c8c57c3d5256e51370618ceb1eade6913242cf58d5e02bfa185bf2908'),
            SourceBinding('FinitePGroups/Thesis/T317GuardFibres.lean', 13049, '4c68a3e801f5c7a808753c79be7159730fc9e7bb06e1fbda8cb7b27dda282e5a'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D21MetacyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 7353, '5b8f557bc5577caa5421c0fd2a9a68e2d77d60176ead57e7cf44d9c368ccd77e'),
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 9622, '60f7bbd6d9c0d16c1c1dcb5c11560b658d23597079b59f6f3f849d9619ae54a8'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean', 8570, '74ce2272b164a3755792f61f6e14b3f2a019668da7b74c13110a293d6084c132'),
            SourceBinding('FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean', 10283, '523a70093de0f9ef3a4f0a579a5a2c1b138a7bd785abb455dd7be0c9cc6dcb71'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.D2bDerivedSlice'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.D2bDerivedSlice')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L210ThreeWayFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L210ThreeWayFibres.lean', 5036, 'fcda5412456244b0640ef49f43aa2417425f25618577a294c0b5aad0cf4efa21'),
            SourceBinding('FinitePGroups/Preliminaries/L210ThreeWayFibres.lean', 6477, '8489b365bc24fc8c7b77e983152e9224ba36c90fd3936977cbec7702cf8e9912'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma210'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma210')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean', 9330, '679313cd016cc38d26ec074f2c7d046eb9624777e2da9383099d7f0bfa3e40cc'),
            SourceBinding('FinitePGroups/Preliminaries/L218PresentedGroupFibres.lean', 9013, 'd697199491487d88102a70c5034cc6ac9002140a8ffaf9c39926d4b525fd7e43'),
            ('import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycCard'),
            ('import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycCard')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean', 7088, '231831e80530e49db5e3dcc0884441693d6a941f890f718334714e687c9bd072'),
            SourceBinding('FinitePGroups/Preliminaries/L28InnerMetacyclicFibres.lean', 8810, 'dd745b43536211328f6ee7331123af859d748151c59da5a5d4c9294bed48c266'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma28'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Preliminaries.Lemma28')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8053, 'edc409e07d59b7b4e984b6b08d8f40cf575c9848ff5d9678e7f697d9d67f2a8c'),
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8545, 'b006e705ad6137f6e0bb1d7b3fb702116214e424a6895e1181cf92513d2a607e'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219UnitsSylow.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylow.lean', 10968, 'd7ddfd223a8b5422e9bd953c3aaf7f07ccb01a65bb26def86cea8e8e24a970e2'),
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylow.lean', 10679, '6c444458beaaaafad0b3935db4e3af384dc38566b853f32b8642c626f2101a87'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean', 7533, '2fe3b8b26afbb67815d9b9911f9e5fab60d7cbb9609e6257ef26f435a95cf348'),
            SourceBinding('FinitePGroups/Preliminaries/L219UnitsSylowFibres.lean', 5408, '065dda38538857bf2ac53f3109c8c500b14335eaca3462f9c060d5e10aac57c4'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean', 12537, '54d3475fe0f4da04c25d7e2df455ad334e3e3c6b5602c0d9957fefd6a7e9cb2b'),
            SourceBinding('FinitePGroups/Preliminaries/L219XuHallBasisFibres.lean', 11813, 'fb2280320f67bbcae0c979b8f85872adc1653ffebb7f1a42be84bb1c2febf333'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma216'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Lemma216')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219SubgroupChainFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219SubgroupChainFibres.lean', 7628, '58062b535d311d2a9db19c746e653b6e987f26f05eb7f3ed878f540cf900e1cf'),
            SourceBinding('FinitePGroups/Preliminaries/L219SubgroupChainFibres.lean', 8390, '5f5b54631679da1045f41b28c6d854fd5d68b3de762100e1b6c354c64c5178d9'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External', 'import FinitePGroups.Preliminaries.L219UnitsSylow'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External', 'import FinitePGroups.Preliminaries.L219UnitsSylow')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L32Xu612Compose.lean',
            SourceBinding('FinitePGroups/Preliminaries/L32Xu612Compose.lean', 8401, '4125b598ee874443074ee00cf82848c036e8ef2c05f564ed4a6f463ad91b818c'),
            SourceBinding('FinitePGroups/Preliminaries/L32Xu612Compose.lean', 9723, '17835aeb5a0ddf20698f95292e55ccbb1e3ad782094bde27e82fe716604e51a1'),
            ('import FinitePGroups.Preliminaries.Xu612StatementPay', 'import FinitePGroups.Preliminaries.Xu612Blackburn5220', 'import FinitePGroups.Preliminaries.Lemma32ExponentSourceInterface'),
            ('import FinitePGroups.Preliminaries.Xu612StatementPay', 'import FinitePGroups.Preliminaries.Xu612Blackburn5220', 'import FinitePGroups.Preliminaries.Lemma32ExponentSourceInterface')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T315GuardFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T315GuardFibres.lean', 14763, '4765ec50e551cc15b74f2b836660bdac5ef87166f06a5ec4b9f4ebc32156f938'),
            SourceBinding('FinitePGroups/Thesis/T315GuardFibres.lean', 18722, 'e204b7ce0ea994630c00f49ed8eb46cda899364ccab00f95baeffdc79d342bf9'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T315Families', 'import FinitePGroups.Thesis.T315ClassificationCover', 'import FinitePGroups.Thesis.T3xxCoverSlice', 'import FinitePGroups.Thesis.T315GuardCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T315Families', 'import FinitePGroups.Thesis.T315ClassificationCover', 'import FinitePGroups.Thesis.T3xxCoverSlice', 'import FinitePGroups.Thesis.T315GuardCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317GuardFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T317GuardFibres.lean', 13049, '4c68a3e801f5c7a808753c79be7159730fc9e7bb06e1fbda8cb7b27dda282e5a'),
            SourceBinding('FinitePGroups/Thesis/T317GuardFibres.lean', 15414, 'a2e6161b6d208d7caaf0c691c8332d10ca9c8b4a816781b59a927359e248cf64'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317ClassificationCover')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317FamilyWave.lean',
            SourceBinding('FinitePGroups/Thesis/T317FamilyWave.lean', 27699, 'fbc8beea389b365867e178483ca680f7d0c049d35c0c8bf70627acbc6718be60'),
            SourceBinding('FinitePGroups/Thesis/T317FamilyWave.lean', 80258, '1d3020f0607d6df8ba2cf6a23d6acee21d37470f58943288ec0ccad936303605'),
            ('import Mathlib', 'import Mathlib.GroupTheory.SemidirectProduct', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.Family311NonEmptyII'),
            ('import Mathlib', 'import Mathlib.GroupTheory.SemidirectProduct', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.Presentations', 'import FinitePGroups.Foundations.MetaCycExactOrder', 'import FinitePGroups.Foundations.MetaCycDerived', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.Family311NonEmptyII')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T317PresentedFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T317PresentedFibres.lean', 11061, '3642bb4f3237a11c12327ef35f9bb22210b372c01951c270b35b788a62373d20'),
            SourceBinding('FinitePGroups/Thesis/T317PresentedFibres.lean', 12890, '9b03fe96a0e64e2706145aecf3d3ac66eade54b83a2ee3711b20295a1341503a'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317FamilyWave'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T317Families', 'import FinitePGroups.Thesis.T317FamilyWave')),
    ),
    source_approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_REPAIRED_SOURCE_ACCEPTANCE_02.json', 9896, 'b2c67436a072c357a7ab9352e217ebdf05ce92d8a284db6d8137dfd5410e6429'),
    recipe_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_REPAIRED_CURRENT_HASH_RECIPE_DECISION_02.json', 3458, '1640b3492d7f23e042115c121f6b3fbc996a0dbac9f99d0e492698c8e09dbc26'),
    import_graph_sha256='bfd33bd5c868b2a9f80681759717664b86b57475a080f2208543467d679d6a1c',
    approved_graph=RecoveryGraphPolicy(
        recovered_graph_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/RECOVERED_PAID_IMPORT_GRAPH_01.json', 289797, 'bda47e52f6999c9065666d813bc3c0ba0f4960598689f89d20d735c6f39b4f18'),
        graph_evidence_ref=SourceBinding('work/session/FRONTIER-20261115-R9/source-profile-integration/graph/v1/APPROVED_IMPORT_GRAPH_EVIDENCE_01.json', 671087, '3c092c4d04f8d2c6ab89987dc33833ca39a1cedd84af4d5c1cb8cdc499b0948d'),
        approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/REPAIRED_IMPORT_GRAPH_APPROVAL_02.json', 87070, '364225dc69bda28a0bf8100c6143ba8a4ccb1f257926d97abaf93bc5f7a39027')),
)

# Fourth immutable native-error profile. Prior profiles and execution code remain frozen.
R9_NATIVE_ERROR_RECOVERY_TARGET = 'R9_NATIVE_ERROR_TREE_2094DA65_RECOVERY_V3'
R9_NATIVE_ERROR_REQUEST_ID = 'BR-R9-NATIVE-ERROR-TREE-RECOVERY-03'
R9_NATIVE_ERROR_MANIFEST_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_ERROR_RECOVERY_MANIFEST_03.json'
R9_NATIVE_ERROR_ACCEPTANCE_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_ERROR_RECOVERY_IMPLEMENTATION_ACCEPTANCE_03.json'
_R9_NATIVE_ERROR_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256='a26c29db68caf8f26aa2c38f6a55bcac4ad0f826fda3340daef1327ced521426',
    expected_ref=SourceBinding('work/session/FRONTIER-20261115-R9/native-error-profile-integration/candidate/source/v2/EXPECTED_NATIVE_ERROR_SOURCE_VECTOR_01.json', 166667, '288ad55bb2b20b1709e6bd730d8d5d3ef6c0b018e92460efdd58e837ad56a28d'),
    source_deltas=_R9_REPAIRED_SOURCE_POLICY.source_deltas + (
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D21MetacyclicFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 9622, '60f7bbd6d9c0d16c1c1dcb5c11560b658d23597079b59f6f3f849d9619ae54a8'),
            SourceBinding('FinitePGroups/Preliminaries/D21MetacyclicFibres.lean', 9663, '1714d6bae78e73636efec7453b1d8d3b7fc57125052bd6c57c43a77051d07fe3'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.MetacyclicQuotient')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D27TypeInvariantGate.lean',
            SourceBinding('FinitePGroups/Preliminaries/D27TypeInvariantGate.lean', 7153, '8f1507cf7de9e24628b162e2496c1f42e31bd5b2494589681d2814fd6f93ff7d'),
            SourceBinding('FinitePGroups/Preliminaries/D27TypeInvariantGate.lean', 7146, '9bd21d211384eeb84c00c4cff2a4b2812a64b60be6a7ff85ecfb074d97548477'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/D27SemanticClosure.lean',
            SourceBinding('FinitePGroups/Preliminaries/D27SemanticClosure.lean', 8950, '55fb53f30ed8c35774bfd695e2652ad7522e365cb352ba65217c137d7ba3025b'),
            SourceBinding('FinitePGroups/Preliminaries/D27SemanticClosure.lean', 8943, '9c7da3719456e7f946cab1dec3d2dc2b44c8fc70ea1ee9ae6d24b9edd3b0d6e5'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Foundations.RegularPGroup', 'import FinitePGroups.Preliminaries.Lemma216Reduction', 'import FinitePGroups.Preliminaries.D2bDerivedSlice')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean',
            SourceBinding('FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean', 22557, '11994468b107ef443b29e9134153a758addd724dab8e06c78f85bbad341323bb'),
            SourceBinding('FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean', 22564, 'c9d33058c3d282a035355b55dcbc68723a623c059c85753537abc73e25f8ed80'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Lemma32RankTwoOrderStructure', 'import FinitePGroups.Preliminaries.Lemma32FibresPGuardedSourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.Lemma32RankTwoOrderStructure', 'import FinitePGroups.Preliminaries.Lemma32FibresPGuardedSourceInterface', 'import FinitePGroups.Preliminaries.Lemma216Conditional')),
        ApprovedSourceDelta(
            'FinitePGroups/Thesis/T311IsoFibres.lean',
            SourceBinding('FinitePGroups/Thesis/T311IsoFibres.lean', 14069, '25ec02b8845e0ae3ee6b83207e7e8daf22aa5df68b9c4cf3f013065b34681d07'),
            SourceBinding('FinitePGroups/Thesis/T311IsoFibres.lean', 14135, 'c426e278525c5012d7067dfa9bffde265825cb0e198503cf1aef512e6c91c2aa'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.T311FamilyGuards'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Thesis.ClassificationFamilies', 'import FinitePGroups.Thesis.T311ClassificationCover', 'import FinitePGroups.Thesis.Family311NonEmpty', 'import FinitePGroups.Thesis.Family311NonEmptyII', 'import FinitePGroups.Thesis.Family311NonEmptyV', 'import FinitePGroups.Thesis.Family311NonEmptyIIIGeneral', 'import FinitePGroups.Thesis.Family311NonEmptyVI', 'import FinitePGroups.Thesis.Family311NonEmptyVII', 'import FinitePGroups.Thesis.Family311NonEmptyVIII', 'import FinitePGroups.Thesis.Family311NonEmptyIX', 'import FinitePGroups.Thesis.T311FamilyGuards')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219HomOrderFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11570, 'ee7ee760fe24907896b1d5678a4b9f3a195ad90155c8d7d6130cc247db7e0f28'),
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11932, '4899de21ca415e605c0f18cac69beedb43de298235beb56490ad2ea777d280b0'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8545, 'b006e705ad6137f6e0bb1d7b3fb702116214e424a6895e1181cf92513d2a607e'),
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8810, 'b550708639d04fc46646c4ccf4e0bf42aceb367fa813f893549d1c3e55f75248'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L217CorrectedCheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L217CorrectedCheckFibres.lean', 5633, '13c6b9a4440d466ec42a92843939e63d97bb04abb6cce27e145c0131fa67a8bd'),
            SourceBinding('FinitePGroups/Preliminaries/L217CorrectedCheckFibres.lean', 5577, 'be1834252a7c28cc180fd39ab79f9aa44937adbea43fc8c6687d1b22c9944bbf'),
            ('import FinitePGroups.Preliminaries.Lemma217', 'import FinitePGroups.Preliminaries.Lemma217Slice', 'import FinitePGroups.Preliminaries.L217CorrectedFibres'),
            ('import FinitePGroups.Preliminaries.Lemma217', 'import FinitePGroups.Preliminaries.Lemma217Slice', 'import FinitePGroups.Preliminaries.L217CorrectedFibres')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/DerivedNotExponentP.lean',
            SourceBinding('FinitePGroups/Preliminaries/DerivedNotExponentP.lean', 79739, '71b106da15cb741eb5a7839bd146211eb0f310af0363446a3a13ff744ed393f2'),
            SourceBinding('FinitePGroups/Preliminaries/DerivedNotExponentP.lean', 80000, '986881abc05b9685f0fbacbd04ea7e58bf06e502d1b5d84377982f15798b09ad'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.Lemma28', 'import FinitePGroups.Preliminaries.Lemma212', 'import FinitePGroups.Preliminaries.ClassTwoMetacyclic', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1'),
            ('import Mathlib', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Foundations.Conventions', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.Lemma28', 'import FinitePGroups.Preliminaries.Lemma212', 'import FinitePGroups.Preliminaries.ClassTwoMetacyclic', 'import FinitePGroups.Preliminaries.ClassThreeRegular', 'import FinitePGroups.Preliminaries.ClassThreeOmegaMho', 'import FinitePGroups.Preliminaries.Commutator', 'import FinitePGroups.Preliminaries.Prop221', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L31RankBoundedFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L31RankBoundedFibres.lean', 4271, 'a5dbffa79a4618d5cb0250e1a8959e47922151b3ec98a512dcfcf34c405635a2'),
            SourceBinding('FinitePGroups/Preliminaries/L31RankBoundedFibres.lean', 4043, 'b26d6cde923e1cef429ca39ccf53e1b7f5cde2c14273c709b058b56a6e2ecd96'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1', 'import FinitePGroups.Foundations.Metacyclic'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.BurnsideBasis', 'import FinitePGroups.Preliminaries.BurnsideBasisTB1', 'import FinitePGroups.Foundations.Metacyclic', 'import FinitePGroups.Preliminaries.DerivedNotExponentP')),
    ),
    source_approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_ERROR_SOURCE_ACCEPTANCE_03.json', 7586, '15a24ceafb3ae4a062494e60b2f3c1c6dd9aa7b142942729f93ee03e10cd0edd'),
    recipe_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_ERROR_CURRENT_HASH_RECIPE_DECISION_03.json', 6079, 'c098be3bade8ab8c0220d11b95e6ed57c3e89b4bef971c53467dfc37e8e76910'),
    import_graph_sha256='def5b225820a2bb40e47f71c461ef53d95a0c26bdca339fdeb294347560cbe35',
    approved_graph=RecoveryGraphPolicy(
        recovered_graph_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/RECOVERED_PAID_IMPORT_GRAPH_01.json', 289797, 'bda47e52f6999c9065666d813bc3c0ba0f4960598689f89d20d735c6f39b4f18'),
        graph_evidence_ref=SourceBinding('work/session/FRONTIER-20261115-R9/native-error-profile-integration/candidate/graph/v1/DETACHED_IMPORT_GRAPH_EVIDENCE_01.json', 683548, '1fc71b8d460d95cb8e94529052d2279c8d86e2485333ce8ae156770f58469b54'),
        approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/NATIVE_ERROR_IMPORT_GRAPH_APPROVAL_03.json', 99488, '6b6620eda8050ecb7bed6b2836e36567324fcaa011acea529e76152476891f93')),
)

# Fifth immutable residual-error profile; prior profiles and execution remain unchanged.
R9_NATIVE_RESIDUAL_RECOVERY_TARGET = 'R9_NATIVE_RESIDUAL_TREE_2094DA65_RECOVERY_V4'
R9_NATIVE_RESIDUAL_REQUEST_ID = 'BR-R9-NATIVE-RESIDUAL-TREE-RECOVERY-04'
R9_NATIVE_RESIDUAL_MANIFEST_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_MANIFEST_04.json'
R9_NATIVE_RESIDUAL_ACCEPTANCE_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_04.json'
_R9_NATIVE_RESIDUAL_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256='ad74a6bc9b41a51b787987190c8b69bc4f3433b9332b29e5846752b633ad6f3e',
    expected_ref=SourceBinding('work/session/FRONTIER-20261115-R9/native-residual-repair/candidate/cumulative/v1/EXPECTED_NATIVE_RESIDUAL_SOURCE_VECTOR_01.json', 166664, '09b61078789d2938a5eeb073953872665ac181548937777d8eb007796be5764f'),
    source_deltas=_R9_NATIVE_ERROR_SOURCE_POLICY.source_deltas + (
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219HomOrderFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11932, '4899de21ca415e605c0f18cac69beedb43de298235beb56490ad2ea777d280b0'),
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11941, '450d3cbe32e4baf5891b29f555ad5905f49e15816bae6bf3b0294e784272ee2a'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8810, 'b550708639d04fc46646c4ccf4e0bf42aceb367fa813f893549d1c3e55f75248'),
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8840, 'a2ce7052429ae6aa62ac43a5b8a6fe491a0f8687253dda1cc91b3eb3258f4942'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L212CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L212CheckFibres.lean', 7684, '499a67462d4016901db9a0b368c7fba04f2fe589edb8a63bc34e19190ee4ae74'),
            SourceBinding('FinitePGroups/Preliminaries/L212CheckFibres.lean', 7746, '375b765bcf0937311d20c10cbfc7cdc3b522bdabfaaf16e2c43a208dc41cef74'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.Lemma212OmegaSourceInterface', 'import FinitePGroups.Preliminaries.L31RankBoundedFibres'),
            ('import Mathlib', 'import FinitePGroups.Foundations.OmegaMho', 'import FinitePGroups.Preliminaries.Lemma212OmegaSourceInterface', 'import FinitePGroups.Preliminaries.L31RankBoundedFibres', 'import FinitePGroups.Preliminaries.D2bDerivedSlice')),
    ),
    source_approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_RESIDUAL_SOURCE_ACCEPTANCE_04.json', 4971, '0990a000b9decdabc605b5d7a685b57d8987d56374d0f79ada54537dd421dbab'),
    recipe_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_RESIDUAL_CURRENT_HASH_RECIPE_DECISION_04.json', 6089, '05f1a3f4135e3ca7e73e4ffd7a287313828df061a864c197a8e8207d01549aa0'),
    import_graph_sha256='b6c3b1316ef79c9d6f640023c1d6f82d33f4dda049378a1ffb04b2401c2e73f8',
    approved_graph=RecoveryGraphPolicy(
        recovered_graph_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/RECOVERED_PAID_IMPORT_GRAPH_01.json', 289797, 'bda47e52f6999c9065666d813bc3c0ba0f4960598689f89d20d735c6f39b4f18'),
        graph_evidence_ref=SourceBinding('work/session/FRONTIER-20261115-R9/native-residual-repair/candidate/graph/v1/DETACHED_IMPORT_GRAPH_EVIDENCE_01.json', 687296, '7ae79c224268e795c630824afde86343f8a6f741d13ff2c596393f449819bb99'),
        approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/NATIVE_RESIDUAL_IMPORT_GRAPH_APPROVAL_04.json', 102291, '75b87515f9282f088b5993b3c852596aac866197275dc11aa961ccdebf53c90c')),
)

# Sixth immutable L219 residual profile; earlier profiles and executable code are unchanged.
R9_L219_RECOVERY_TARGET = 'R9_NATIVE_RESIDUAL_TREE_2094DA65_RECOVERY_V5'
R9_L219_REQUEST_ID = 'BR-R9-NATIVE-RESIDUAL-TREE-RECOVERY-05'
R9_L219_MANIFEST_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_MANIFEST_05.json'
R9_L219_ACCEPTANCE_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_NATIVE_RESIDUAL_RECOVERY_IMPLEMENTATION_ACCEPTANCE_05.json'
_R9_L219_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256='c0fb38adeb377cb9c607134a588db7d9e71096e13c0a5e6357dd73981d7227c2',
    expected_ref=SourceBinding('work/session/FRONTIER-20261115-R9/l219-native-profile-preparation/candidate/source/v2/EXPECTED_L219_SOURCE_VECTOR_05.json', 166644, 'a01e5d3b6b23200f570bc8672cbddbed296a8d6de19d56fed6d30924f73b61de'),
    source_deltas=_R9_NATIVE_RESIDUAL_SOURCE_POLICY.source_deltas + (
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219HomOrderFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11941, '450d3cbe32e4baf5891b29f555ad5905f49e15816bae6bf3b0294e784272ee2a'),
            SourceBinding('FinitePGroups/Preliminaries/L219HomOrderFibres.lean', 11889, '84d7e8e569da8fa383ddaf72ca34e51e3e056706705dd320d134e90e1e48d84f'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
        ApprovedSourceDelta(
            'FinitePGroups/Preliminaries/L219CheckFibres.lean',
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8840, 'a2ce7052429ae6aa62ac43a5b8a6fe491a0f8687253dda1cc91b3eb3258f4942'),
            SourceBinding('FinitePGroups/Preliminaries/L219CheckFibres.lean', 8854, '8a540b9537bdd914c4247604868b3d73a257dd3a78af663c4dfd37fe79ebde27'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External'),
            ('import Mathlib', 'import FinitePGroups.Preliminaries.L219External')),
    ),
    source_approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_RESIDUAL_SOURCE_ACCEPTANCE_05.json', 5873, 'ef8344a7d65b9ea91d590ab3a3e32f17aa8169070f510b5cae35d955f7d5b4b6'),
    recipe_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/FINAL_NATIVE_RESIDUAL_CURRENT_HASH_RECIPE_DECISION_05.json', 6128, '55384951b9af861d1d9ad4bcc72ce9e3e6d03d1a68199fdb1ab5ef87c451b857'),
    import_graph_sha256='b6c3b1316ef79c9d6f640023c1d6f82d33f4dda049378a1ffb04b2401c2e73f8',
    approved_graph=RecoveryGraphPolicy(
        recovered_graph_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/RECOVERED_PAID_IMPORT_GRAPH_01.json', 289797, 'bda47e52f6999c9065666d813bc3c0ba0f4960598689f89d20d735c6f39b4f18'),
        graph_evidence_ref=SourceBinding('work/session/FRONTIER-20261115-R9/l219-native-profile-preparation/candidate/graph/v1/DETACHED_IMPORT_GRAPH_EVIDENCE_05.json', 688923, '56885903ec95b88779268911165d7e7217706887da14a8ee8be78d042b62d665'),
        approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/NATIVE_RESIDUAL_IMPORT_GRAPH_APPROVAL_05.json', 103927, '4784c76ba8f9b99d7deff149f227761fcd70d044d66c34498784e5ad78b4fa5f')),
)

# Seventh immutable profile: current-controller successor; all earlier profiles stay unchanged.
R9_CURRENT_CONTROLLER_RECOVERY_TARGET = 'R9_CURRENT_CONTROLLER_TREE_2094DA65_RECOVERY_V6'
R9_CURRENT_CONTROLLER_REQUEST_ID = 'BR-R9-CURRENT-CONTROLLER-TREE-RECOVERY-06'
R9_CURRENT_CONTROLLER_MANIFEST_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_MANIFEST_06.json'
R9_CURRENT_CONTROLLER_ACCEPTANCE_PATH = 'work/session/FRONTIER-20261115-R9/main/FULL_TREE_CURRENT_CONTROLLER_RECOVERY_IMPLEMENTATION_ACCEPTANCE_06.json'
_R9_CURRENT_CONTROLLER_SOURCE_POLICY = RecoverySourcePolicy(
    expected_source_sha256=_R9_L219_SOURCE_POLICY.expected_source_sha256,
    expected_ref=_R9_L219_SOURCE_POLICY.expected_ref,
    source_deltas=_R9_L219_SOURCE_POLICY.source_deltas,
    source_approval_ref=_R9_L219_SOURCE_POLICY.source_approval_ref,
    recipe_ref=_R9_L219_SOURCE_POLICY.recipe_ref,
    import_graph_sha256=_R9_L219_SOURCE_POLICY.import_graph_sha256,
    approved_graph=RecoveryGraphPolicy(
        recovered_graph_ref=_R9_L219_SOURCE_POLICY.approved_graph.recovered_graph_ref,
        graph_evidence_ref=SourceBinding('work/session/FRONTIER-20261115-R9/arch2-current-producer-profile-preparation/candidate/graph/v1/DETACHED_IMPORT_GRAPH_EVIDENCE_06.json', 688935, 'c6b8f4251ae7126f1e4ee6c10c8491ed363d54baa460ec4e3924783911207604'),
        approval_ref=SourceBinding('work/session/FRONTIER-20261115-R9/main/CURRENT_CONTROLLER_IMPORT_GRAPH_APPROVAL_06.json', 103950, '0ed2d5df7589366ac35420a172aee93858f6c2773e13d809cad91e76500bafa4')),
)

_RECOVERY_PROFILES = MappingProxyType({
    RECOVERY_TARGET: RecoveryProfile(
        RECOVERY_TARGET, REQUEST_ID, MANIFEST_PATH, ACCEPTANCE_PATH, CURRENT_INPUT_PATHS,
        source_policy=_LEGACY_SOURCE_POLICY),
    R9_RECOVERY_TARGET: RecoveryProfile(
        R9_RECOVERY_TARGET, R9_REQUEST_ID, R9_MANIFEST_PATH, R9_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_LEGACY_SOURCE_POLICY),
    R9_REPAIRED_RECOVERY_TARGET: RecoveryProfile(
        R9_REPAIRED_RECOVERY_TARGET, R9_REPAIRED_REQUEST_ID,
        R9_REPAIRED_MANIFEST_PATH, R9_REPAIRED_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_R9_REPAIRED_SOURCE_POLICY),
    R9_NATIVE_ERROR_RECOVERY_TARGET: RecoveryProfile(
        R9_NATIVE_ERROR_RECOVERY_TARGET, R9_NATIVE_ERROR_REQUEST_ID,
        R9_NATIVE_ERROR_MANIFEST_PATH, R9_NATIVE_ERROR_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_R9_NATIVE_ERROR_SOURCE_POLICY),
    R9_NATIVE_RESIDUAL_RECOVERY_TARGET: RecoveryProfile(
        R9_NATIVE_RESIDUAL_RECOVERY_TARGET, R9_NATIVE_RESIDUAL_REQUEST_ID,
        R9_NATIVE_RESIDUAL_MANIFEST_PATH, R9_NATIVE_RESIDUAL_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_R9_NATIVE_RESIDUAL_SOURCE_POLICY),
    R9_L219_RECOVERY_TARGET: RecoveryProfile(
        R9_L219_RECOVERY_TARGET, R9_L219_REQUEST_ID,
        R9_L219_MANIFEST_PATH, R9_L219_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_R9_L219_SOURCE_POLICY),
    R9_CURRENT_CONTROLLER_RECOVERY_TARGET: RecoveryProfile(
        R9_CURRENT_CONTROLLER_RECOVERY_TARGET, R9_CURRENT_CONTROLLER_REQUEST_ID,
        R9_CURRENT_CONTROLLER_MANIFEST_PATH, R9_CURRENT_CONTROLLER_ACCEPTANCE_PATH,
        R9_CURRENT_INPUT_PATHS, True, source_policy=_R9_CURRENT_CONTROLLER_SOURCE_POLICY),
})
RECOVERY_TARGETS = tuple(_RECOVERY_PROFILES)


# Already paid graph recovered by Main without reopening the 64 MB record stream.
# This is the sole original graph authority for this narrow append-only path.
_RECOVERED_PAID_GRAPH_REF = SourceBinding(
    "work/session/FRONTIER-20261115-R9/main/RECOVERED_PAID_IMPORT_GRAPH_01.json",
    289797, "bda47e52f6999c9065666d813bc3c0ba0f4960598689f89d20d735c6f39b4f18")


def recovery_graph_binding(profile: RecoveryProfile) -> dict | None:
    """Current graph subject, distinct from the authentic original plan."""
    policy = profile.source_policy
    if policy.approved_graph is None:
        return None
    _need(profile.native_identity_required is True, "APPROVED_GRAPH_REQUIRES_NATIVE_PROFILE")
    return {
        "schema": "LOCAL_TREE_APPROVED_IMPORT_GRAPH_BINDING_V1",
        "original_plan": dict(_PLAN_REF),
        "original_import_graph_sha256": _LEGACY_SOURCE_POLICY.import_graph_sha256,
        "effective_import_graph_sha256": policy.import_graph_sha256,
        "source_vector_sha256": policy.expected_source_sha256,
        **policy.approved_graph.binding(),
    }


def _graph_profile_subject(profile: RecoveryProfile) -> dict:
    return {
        "target": profile.target, "request_id": profile.request_id,
        "manifest_path": profile.manifest_path, "acceptance_path": profile.acceptance_path,
        "native_identity_required": profile.native_identity_required,
        "source_policy": profile.source_policy.graph_source_binding(),
    }


def _reviewed_graph_deltas(policy: RecoverySourcePolicy) -> tuple[ApprovedSourceDelta, ...]:
    historical = _LEGACY_SOURCE_POLICY.source_deltas
    _need(type(policy.source_deltas) is tuple
          and policy.source_deltas[:len(historical)] == historical,
          "SOURCE_LEGACY_DELTA_CHAIN")
    result = policy.source_deltas[len(historical):]
    for delta in result:
        _need(type(delta) is ApprovedSourceDelta
              and type(delta.imports_before) is tuple and type(delta.imports_after) is tuple
              and all(type(line) is str for line in delta.imports_before + delta.imports_after)
              and delta.before.path == delta.source_path == delta.after.path,
              "SOURCE_IMPORT_REVIEW_REQUIRED")
    return result
