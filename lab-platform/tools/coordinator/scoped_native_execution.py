"""Main/runner execution of a scoped native leaf, above read-only evidence.

Admission, retained Job gates, actual launch preparation and publication remain
mandatory here. The evidence owner never calls this execution composition.
"""
from __future__ import annotations
import scoped_leaf_producer_r12 as evidence
import native_parent_catalog as parent
import native_artifact_map as artifact_maps
import native_paid_map as paid_maps
import build_evidence_io as native_io
from scoped_leaf_producer_r12 import (
    DEFAULT_BUILD_TIMEOUT_S,
    KIND,
    Path,
    TAG,
    TARGET,
    _current_map,
    _material_setup,
    _module,
    _output,
    _paid_change_reader,
    _paid_l4_context,
    _phase_guard_scope,
    _setup_map,
    _stage,
    check_lock,
    closing,
    command,
    consumer,
    datetime,
    fingerprint,
    fingerprint_bound,
    fresh,
    grant_owner,
    leaf,
    legacy_protocol,
    native_records,
    need,
    os,
    outputs_absent,
    preflight,
    recorded_native_publication,
    requests,
    selected,
    source_digest,
    sqlite3,
    sys,
    target_check,
    time,
    timezone,
    trusted_inputs,
    validate_recorded,
    verify_setup,
    verify_single_head,
)

import build_intent_policy as _static_build_intent_policy
import build_resource_native as _static_build_resource_native
import build_scope_validation as _static_build_scope_validation
import native_parent_catalog as _static_native_parent_catalog
import native_publication_state as _static_native_publication_state
import scoped_leaf_producer_r12 as _static_scoped_leaf_producer_r12

def admission(root,target=TARGET):
    guard = _static_build_scope_validation
    root = Path(root).resolve()
    outputs_absent(root,target)
    reason = guard.intent_reason(root, KIND, target)
    need(not reason, reason)
    connpath = root / ".coord/state.sqlite"
    with closing(sqlite3.connect(connpath.as_uri() + "?mode=ro", uri=True)) as conn:
        done = conn.execute("SELECT 1 FROM builds WHERE state='DONE' AND exit_code=0 AND "
                            "((build_kind='LAKE_MODULE' AND validated_target=?) OR "
                            "(build_kind=? AND validated_target=?)) LIMIT 1", (_module(target), KIND, target)).fetchone()
    need(done is None, "PRIOR_OFFICIAL_MODULE_PRODUCTION")


def supervisor_identity(root, job, row):
    from ctypes import byref, wintypes, WinDLL, POINTER
    pid = os.getpid()
    need(type(row["pid"]) is int and row["pid"]==pid, "ORIGINAL_NATIVE_SUPERVISOR_PID")
    launch = root / ".coord/build_exit" / (job["build_id"] + ".ordinary.supervisor.launch.json")
    raw,_ = leaf.file_bytes(root,launch,retain=True,limit=65536)
    record=leaf.strict_json(raw)
    identity=record["native_identity"]
    native_records._ordinary_lean_native(identity,pid,str(Path(sys.executable).resolve()),
                                      record["popen_before_utc"],record["popen_after_utc"])
    k=WinDLL("kernel32",use_last_error=True)
    k.GetCurrentProcess.restype=wintypes.HANDLE
    k.GetProcessTimes.argtypes=[wintypes.HANDLE,*([POINTER(wintypes.FILETIME)]*4)]
    k.GetProcessTimes.restype=wintypes.BOOL
    times=[wintypes.FILETIME() for _ in range(4)]
    need(k.GetProcessTimes(k.GetCurrentProcess(),*(byref(t) for t in times)), "CURRENT_PROCESS_TIMES")
    created=(times[0].dwHighDateTime<<32)|times[0].dwLowDateTime
    need(record["supervisor_pid"]==pid and identity["creation_filetime_100ns"]==created, "ORIGINAL_SUPERVISOR_CREATION")


def _controller_gate(root, job, row, read_row, timeout):
    """Wait only for the original live controller's durable PID commit, before any native head."""
    import ctypes
    from ctypes import wintypes
    original = dict(dict(row),pid=None)
    need(original["state"]=="RUNNING" and original["tokens"]==1 and row["pid"] in (None,os.getpid())
         and legacy_protocol.job_context(row)==job, "PENDING_ORIGINAL_JOB")
    raw,ctx_ref = leaf.file_bytes(root,root/".coord/build_exit"/(job["build_id"]+".ordinary.context.json"),
                            retain=True,limit=65536)
    context=leaf.strict_json(raw)
    parent=context["controller_pid"]
    need(context["job"]==job and context["cwd"]==str(root) and type(parent) is int and parent>0
         and parent==os.getppid() and parent!=os.getpid(), "ORIGINAL_CONTROLLER_PARENT")
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
    k.OpenProcess.restype=wintypes.HANDLE
    k.CloseHandle.argtypes=[wintypes.HANDLE]
    k.CloseHandle.restype=wintypes.BOOL
    k.GetCurrentProcess.restype=wintypes.HANDLE
    k.GetProcessTimes.argtypes=[wintypes.HANDLE,*([ctypes.POINTER(wintypes.FILETIME)]*4)]
    k.GetProcessTimes.restype=wintypes.BOOL
    k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    k.WaitForSingleObject.restype=wintypes.DWORD

    def committed():
        current=read_row()
        need(current is not None and dict(dict(current),pid=None)==original, "PENDING_NATIVE_JOB_CHANGED")
        need(current["pid"] is None or current["pid"]==os.getpid(), "COMMITTED_FOREIGN_SUPERVISOR")
        if current["pid"] is None:
            return None
        if context["wait_sync"] is True:
            # Synchronous controller intentionally waits for this supervisor before writing its own result.
            return current
        need(context["wait_sync"] is False,"ORIGINAL_CONTROLLER_MODE")
        # The async controller persists and reads back the handoff before emitting its result.
        # A valid finished result is the durable witness for that boundary, including before/after inputs.
        api = native_io
        prefix=root/".coord/build_exit"/job["build_id"]
        result_path=Path(str(prefix)+".ordinary.controller.json")
        if not os.path.lexists(result_path):
            return None
        try:
            raw,_=api._ordinary_lean_read(root,result_path,262144)
        except ValueError as exc:
            if str(exc) != "ORDINARY_LEAN_V2:INPUT_CHANGED_DURING_READ":
                raise
            return None  # The original create-exclusive write overlapped this bounded read.
        try:
            result=api._ordinary_lean_json(raw.decode("utf-8"))
        except (UnicodeError,ValueError):
            return None  # Its create-exclusive writer may still be filling a new file.
        need(result["schema"]=="ORDINARY_LEAN_CONTROLLER_RESULT_V2" and result["state"]=="HANDED_OFF"
             and result["job"]==job and result["context"]==ctx_ref and result["errors"]==[]
             and result["pid_committed"] is True and result["supervisor_pid"]==os.getpid()
             and result["inputs_after"]==context["inputs_before"],"ASYNC_CONTROLLER_RESULT")
        raw,launch_ref=api._ordinary_lean_read(root,Path(str(prefix)+".ordinary.supervisor.launch.json"),65536)
        launch=api._ordinary_lean_json(raw.decode("utf-8"))
        raw,handoff_ref=api._ordinary_lean_read(root,Path(str(prefix)+".ordinary.handoff.json"),65536)
        handoff=api._ordinary_lean_json(raw.decode("utf-8"))
        need(result["handoff"]==handoff_ref and result["launch"]==launch_ref==handoff["supervisor_launch"]
             and launch["native_identity"]==result["supervisor_creation_identity"]
             and launch["context_sha256"]==handoff["context_sha256"]==ctx_ref["sha256"]
             and handoff["schema"]=="ORDINARY_LEAN_ASYNC_HANDOFF_V2"
             and handoff["supervisor_pid"]==launch["supervisor_pid"]==os.getpid()
             and handoff["pid_commit"]=="COMMITTED" and handoff["supervisor_exit_observed"] is False
             and handoff["ownership"]=="RUNNER_OWNS_NATIVE_LEAN_HEAD","DURABLE_ASYNC_PID_HANDOFF")
        return current

    def creation(handle):
        times=[wintypes.FILETIME() for _ in range(4)]
        need(k.GetProcessTimes(handle,*(ctypes.byref(v) for v in times)), "CONTROLLER_PROCESS_TIMES")
        return (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime

    handle=k.OpenProcess(0x00100000|0x1000,False,parent)  # SYNCHRONIZE and QUERY_LIMITED_INFORMATION
    try:
        # The controller can finish its COMMIT and exit between the first read and OpenProcess.
        current=committed()
        if current is not None:
            return current
        need(handle and creation(handle)<creation(k.GetCurrentProcess()), "CONTROLLER_GONE_OR_REUSED")
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            signal=k.WaitForSingleObject(handle,40)
            current=committed()
            if current is not None:
                return current
            need(signal==258, "CONTROLLER_ENDED_WITHOUT_PID_COMMIT")
        need(False, "CONTROLLER_PID_COMMIT_BUILD_TTL")
    finally:
        if handle:
            k.CloseHandle(handle)


def _sealed_job(root, job):
    target=job["validated_target"]
    path = root / ".coord/state.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        def read_row():
            return conn.execute("SELECT * FROM builds WHERE build_id=?", (job["build_id"],)).fetchone()
        row=read_row()
        if row is not None:
            row=_controller_gate(root,job,row,read_row,DEFAULT_BUILD_TIMEOUT_S)
        need(row is not None and selected(row["build_kind"], row["validated_target"])
             and row["state"] == "RUNNING" and row["class"] == row["resource_class"] == "B2"
             and row["tokens"] == 1 and row["source_fingerprint"] == source_digest(target,root)
             and row["command_origin"] == "MAIN_CANONICAL_BUILDER"
             and row["provenance_status"] == "MAIN_STRUCTURED_VALIDATED"
             and not requests._execution_guard_request_provenance(conn, root, row)
             and legacy_protocol.job_context(row) == job, "MAIN_GRANTED_JOB")
        supervisor_identity(root,job,row)
        grant = grant_owner(root,conn,row,direct_output=True,module=_module(target))
        check_lock(root,job["build_id"],native_records._original_build_lock_receipt(conn,row))
    return grant


def single_head_owner(root):
    """The outer Job contains the dedicated supervisor and exactly one executable slot."""
    resources = _static_build_resource_native
    from ctypes import byref, sizeof, wintypes
    budget=resources.load_budget(root)
    need(budget is not None and budget["MAX_PROCESSES"]>=2, "RESOURCE_BUDGET")
    native=resources.WindowsNative()
    try:
        owner=native.create_owner_job(dict(budget,MAX_PROCESSES=2))
        limits=native.LIMITS()
        returned=wintypes.DWORD()
        native.ok(native.k.QueryInformationJobObject(native.job,9,byref(limits),sizeof(limits),byref(returned)),
                  "DirectLeafJobLimits")
        need(returned.value==sizeof(limits) and limits.basic.flags==0x308 and limits.basic.active_limit==2,
             "INITIAL_PINNED_JOB_LIMITS")
        limits.basic.flags |= 0x2000
        native.ok(native.k.SetInformationJobObject(native.job,9,byref(limits),sizeof(limits)), "DirectLeafKillOnClose")
        native.ok(native.k.QueryInformationJobObject(native.job,9,byref(limits),sizeof(limits),byref(returned)),
                  "DirectLeafReadback")
        need(returned.value==sizeof(limits) and limits.basic.flags==0x2308 and limits.basic.active_limit==2
             and native.members(2)==[os.getpid()] and owner["breakaway_allowed"] is False, "SINGLE_HEAD_JOB")
        return native,{"schema":"DIRECT_LEAF_SINGLE_HEAD_JOB_V1","limit":2,"flags":int(limits.basic.flags),
                       "initial_members":[os.getpid()],"owner":dict(owner,limit_flags=int(limits.basic.flags),kill_on_close=True)}
    except BaseException:
        # Never close a kill-on-close owner around an unobserved child.
        if native.job:
            release_single_head(native)
        raise


def release_single_head(native):
    from ctypes import byref, sizeof, wintypes
    need(native.members(2)==[os.getpid()], "CAP_MEMBERS_BEFORE_CLOSE")
    guards = getattr(native, "phase_guards", None)
    if guards is not None:
        guards.close()
    limit=native.LIMITS()
    returned=wintypes.DWORD()
    native.ok(native.k.QueryInformationJobObject(native.job,9,byref(limit),sizeof(limit),byref(returned)),
              "ReadCapBeforeClose")
    need(returned.value==sizeof(limit) and limit.basic.flags in (0x2308,0x308) and limit.basic.active_limit==2,
         "CAP_POLICY_BEFORE_CLOSE")
    if limit.basic.flags==0x2308:
        limit.basic.flags &= ~0x2000
        native.ok(native.k.SetInformationJobObject(native.job,9,byref(limit),sizeof(limit)),"CapOwnerOnlyClose")
        native.ok(native.k.QueryInformationJobObject(native.job,9,byref(limit),sizeof(limit),byref(returned)),
                  "CapOwnerOnlyReadback")
        need(limit.basic.flags==0x308 and limit.basic.active_limit==2 and native.members(2)==[os.getpid()],
             "CAP_DISARMED_OWNER_ONLY")
    native.close()


def _native_environment(env, pinned):
    overrides = ("LEAN_SYSROOT", "LEAN_PATH", "LEAN_SRC_PATH", "LEAN_PLUGIN_PATH",
                 "LEAN_CC", "LEAN_OPTS", "LEAN_OPTS_JSON")
    for key in overrides:
        need(not env.get(key), "ENVIRONMENT_OVERRIDE:" + key)
    need(not env.get("ELAN_TOOLCHAIN") or env["ELAN_TOOLCHAIN"] == pinned, "TOOLCHAIN_OVERRIDE")
    # An explicitly empty Lean search path can select the working directory.
    # Absence uses the pinned executable's builtin sysroot for implicit imports.
    for key in overrides:
        env.pop(key, None)


def prepare(root, job, env):
    root = Path(root).resolve()
    target=job["validated_target"]
    module=_module(target)
    grant = _sealed_job(root, job)
    admission(root,target)
    bid = job["build_id"]
    inputs = trusted_inputs(root,target)
    need(fresh.canonical_hash({"class":"B2", "target":target, "argv":[TAG,target], "direct_inputs":inputs})
         == job["content_key"], "CHANGED_GRANT_INPUT")
    tool = inputs["toolchain"]
    _native_environment(env, tool["pinned"])
    evidence, _ = leaf.paths(root, bid, module)
    need(not any(os.path.lexists(p) for p in evidence.values()), "PRIOR_EVIDENCE")
    newdir = fresh.fresh_output_dir(root, bid)
    need(not os.path.lexists(newdir), "PRIOR_STAGING")
    raw, source = leaf.file_bytes(root, root/target, retain=True, limit=leaf.MAX_SOURCE_BYTES)
    need(source["sha256"] == source_digest(target,root), "CHANGED_SOURCE")
    source_snapshot = leaf.persist(root, evidence["source"], raw)
    setup_bytes = _material_setup(root,target,inputs)
    setup_snapshot = leaf.persist(root, evidence["setup"], setup_bytes)
    pinned = Path(tool["tools"]["lean"]["path"]).parent.parent
    guards = None
    if os.name == "nt":
        resources = _static_build_resource_native
        paid = _paid_change_reader()
        budget = resources.load_budget(root)
        if budget is not None:
            try:
                guards = paid.NativePhaseGuards(root, pinned, setup_snapshot, budget["RESERVE_PHYSICAL_BYTES"])
            except (OSError, paid.ChangeBindingError):
                # No live guards were acquired. The ordinary full per-file reader remains applicable.
                pass
    cap = None
    try:
        with _phase_guard_scope(guards):
            digest = _current_map(root,target,inputs,setup_snapshot,pinned,initial=True,phase="prepare")
        before = {"schema":"SCOPED_LEAF_BEFORE_V1","job":job,"actual_command":command(root,bid,tool,target),
                  "source":source, "source_snapshot":source_snapshot,"toolchain":tool,"setup_snapshot":setup_snapshot,
                  "inputs":inputs,"artifact_map":digest,"grant":grant,"absent":outputs_absent(root,target)}
        before["configs"] = {n:leaf.file_bytes(root,root/n)[1] for n in ("lean-toolchain","lake-manifest.json","lakefile.toml")}
        cap, limit = single_head_owner(root)
        before["single_native_head"]=limit
        ref = leaf.persist(root,evidence["before"],leaf.canonical(before))
        newdir.parent.mkdir(exist_ok=True)
        newdir.mkdir(exist_ok=False)
        _stage(root,bid,target).parent.mkdir(parents=True,exist_ok=False)
        cap.phase_guards = guards
        return {"reference":ref,"value":before,"cap":cap}
    except BaseException:
        if guards is not None:
            guards.close()
        if cap is not None:
            release_single_head(cap)
        raise


def finish(root, job, prepared, subject, wait, rc):
    need(type(rc) is int and rc == 0, "ACTUAL_NATIVE_ZERO")
    root = Path(root).resolve()
    target=job.get("validated_target",TARGET)
    module=_module(target)
    bid = job["build_id"]
    before = prepared["value"]
    need(prepared["cap"].members(2) == [os.getpid()], "FINAL_SINGLE_HEAD_MEMBERS")
    verify_single_head(before["single_native_head"],os.getpid())
    need(leaf.strict_json(leaf.bound(root, prepared["reference"],retain=True,limit=leaf.MAX_JSON_BYTES)) == before
         and before["job"] == job and _sealed_job(root,job) == before["grant"], "CHANGED_ORIGINAL_BEFORE")
    parent_bound = _static_native_publication_state.parent_bound
    need(parent_bound(root, before["setup_snapshot"], retain=True, limit=leaf.MAX_JSON_BYTES) ==
         _material_setup(root,target,before["inputs"]), "SETUP_COPY_CHANGED")
    inputs = trusted_inputs(root,target)
    need(inputs == before["inputs"], "INPUTS_CHANGED")
    lean = Path(inputs["toolchain"]["tools"]["lean"]["path"])
    guards = getattr(prepared["cap"], "phase_guards", None)
    with _phase_guard_scope(guards):
        need(_current_map(root,target,inputs,before["setup_snapshot"],lean.parent.parent,phase="finish") == before["artifact_map"],
             "ARTIFACT_INPUT_CHANGED")
    stage = _stage(root,bid,target)
    need([p for p in fresh.fresh_output_dir(root,bid).rglob("*") if p.is_file()] == [stage], "ONE_NATIVE_OLEAN")
    _, staged = leaf.file_bytes(root,stage)
    need(staged["bytes"] > 0, "EMPTY_NATIVE_OUTPUT")
    resources = leaf.strict_json(leaf.file_bytes(root,root/".coord/build_exit"/(bid+".resources.json"),
                                                 retain=True,limit=2<<20)[0])
    need(resources["actual_child_exit_code"] == 0 and resources["subject_sha256"] == subject and
         resources["owned_descendants_quiescent"] is True and resources["remaining_descendant_pids"] == [] and
         resources["errors"] == [] and resources["reason"] is None, "NATIVE_RESOURCE_RELEASE")
    admission(root,target)
    actual = leaf.strict_json(leaf.bound(root,wait,retain=True,limit=65536))
    need(actual["subject_sha256"] == subject and type(actual["actual_child_exit_code"]) is int and
         actual["actual_child_exit_code"] == 0 and actual["basis"] == "ORIGINAL_POPEN_WAIT", "NATIVE_WAIT")
    evidence, _ = leaf.paths(root,bid,module)
    destination = _output(root,module)
    output = {"schema":"SCOPED_LEAF_NATIVE_OUTPUT_V1", "before":prepared["reference"], "subject_sha256":subject,
              "build_id":bid,"module":module,"original_wait":wait,"source":before["source"],
              "source_snapshot":before["source_snapshot"],"setup_snapshot":before["setup_snapshot"],
              "output":dict(staged,path=destination.relative_to(root).as_posix()),"stage":staged,
              "artifact_map_before_and_after":before["artifact_map"],"grant":before["grant"]}
    return leaf.persist(root,evidence["output"],leaf.canonical(output))


def publish(root, row, terminal, lock_receipt):
    """Publish one checked inode while the broker still owns its original physical lock."""
    target=row["validated_target"]
    module=_module(target)
    root, bid = Path(root).resolve(), row["build_id"]
    need(selected(row["build_kind"],row["validated_target"]) and row["state"]=="RUNNING"
         and row["tokens"]==1 and terminal["terminal"] is True and terminal["inputs_current"] is True
         and terminal["resource_quiescence_qualified"] is True and terminal["child_returncode"]==0,
         "QUALIFIED_BROKER_SETTLEMENT")
    check_lock(root,bid,lock_receipt)
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as conn:
        conn.row_factory=sqlite3.Row
        owner = grant_owner(root,conn,row,direct_output=True,module=module,
                           through=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    e,_ = leaf.paths(root,bid,module)
    obs = terminal["module_artifact_observation"]
    need(obs["current"] is True and obs["binding"]["path"] == e["output"].relative_to(root).as_posix(), "STAGED_OUTPUT")
    data = leaf.strict_json(leaf.bound(root,obs["binding"],retain=True,limit=leaf.MAX_JSON_BYTES))
    stage,dst = _stage(root,bid,target),_output(root,module)
    need(data["grant"] == owner, "OWNER_PUBLICATION")
    need(data["original_wait"] == terminal["original_wait"] and data["stage"] == leaf.file_bytes(root,stage)[1]
         and data["output"] == dict(data["stage"],path=dst.relative_to(root).as_posix()), "STAGED_OUTPUT_BINDING")
    publish_path = fresh.fresh_output_dir(root,bid)/"publication.json"
    record = {"schema":"SCOPED_NATIVE_LEAF_PUBLICATION_V1","build_id":bid,"original_wait":terminal["original_wait"],
              "resource_observation":terminal["resource_observation"],"lock":lock_receipt,"output":obs["binding"],
              "stage":data["stage"],"destination":data["output"]}
    raw = leaf.canonical(record)
    if os.path.lexists(publish_path):
        need(leaf.file_bytes(root,publish_path,retain=True,limit=65536)[0]==raw, "FOREIGN_PUBLICATION_INTENT")
    else:
        outputs_absent(root,target)
        leaf.persist(root,publish_path,raw)
    newly_linked = not os.path.lexists(dst)
    if newly_linked:
        os.link(stage,dst)
    fresh._plain_path(dst)
    need(os.path.samefile(stage,dst) and leaf.file_bytes(root,dst)[1] == data["output"], "OUTPUT_PUBLICATION")
    receipt = leaf.file_bytes(root,publish_path)[1]
    batch = evidence._batch_module.ACTIVE.get() if evidence._batch_module is not None else None
    if newly_linked and batch is not None:
        batch.note_publication(bid,receipt,dst)
    return receipt


# Bind the unchanged R12 default explicitly for strict source-default checks.
TARGET = "FinitePGroups/FrontierR4/PGroupSelfUpperRestrictionWitness.lean"

# R126 owns its controller, private paid-input state and execution dependencies.
# No R126 producer import, module argument or callback bundle enters this owner.
from contextvars import ContextVar
import hashlib
import re
import scoped_native_runtime as runtime_sources
import native_grant_evidence as grant_evidence
import science_native_grant_r131 as science
import bounded_paid_input_batch_r126 as batch_provider
from scoped_leaf_producer_r12 import _original_jobs

_R126_KIND = "LEAN_FRESH_ARTIFACT"


_R126_MODULE = "FinitePGroups.FrontierR4.PGroupSelfUpperRestrictionWitness"


_R126_TARGET = _R126_MODULE.replace(".", "/") + ".lean"


_R126_PARENTS = ("FinitePGroups.FrontierR4.PCentralPowerLowerAssembly",
           "FinitePGroups.FrontierR4.PGroupNativeInflationRestriction")


_R126_SOURCE = "6f53f5125ddf7ea20d17c14078a77bbaf17634d3953cdb3328ad1ee063ef9006"


_R126_SETUP = "08a24ed92136324a3f507854ee3072b8d7b5ff5b81fe78705bc7d76d6a59cd0f"


_R126_BEFORE = "e336806c71846b25dbdcfd49f48b82bb199485c4923d0d6d604ff482db8b93c7"


_R126_AFTER = "9272773a07a7a244c84c4aa8fc64ec392790aadf39f33a4f8eea50c3aa50dd93"


_R126_EVIDENCE = "work/session/R12-20261119/upper-restriction-witness"


_R126_OPTIONS = {"weak.linter.mathlibStandardSet": True, "relaxedAutoImplicit": False,
           "pp.unicode.fun": True, "maxSynthPendingDepth": 3}


_r126_live_phase_guards = artifact_maps.R126.live_guards


_r126_paid_map_context = artifact_maps.R126.phase


_r126_paid_independent_budget = artifact_maps.R126.budget


_r126_batch_module = None


_r126_paid_l4_context = artifact_maps.R126.l4


def r126_need(ok, reason):
    if not ok:
        raise ValueError("DIRECT_LEAF:" + reason)


def r126__derived(target,root=None,conn=None):
    if target == _R126_TARGET:
        return None
    parent = _static_native_parent_catalog
    return parent.resolve(Path.cwd() if root is None else Path(root).resolve(),target,conn)


def r126__module(target):
    guard = _static_build_intent_policy
    r126_need(guard.native_candidate(target),"UNREGISTERED_TARGET")
    return target.removesuffix(".lean").replace("/",".")


def r126_source_digest(target,root=None):
    spec = r126__derived(target,root)
    return spec.digest if spec is not None else _R126_SOURCE


def r126_selected(kind,target):
    guard = _static_build_intent_policy
    return kind==_R126_KIND and guard.native_candidate(target)


def r126_target_check(root, target):
    try:
        spec = r126__derived(target,root)
        if spec is not None:
            parent = _static_scoped_leaf_producer_r12
            root = Path(root).resolve()
            parent.parent_source(root,spec)
            return True,"",target,root/target
        root = Path(root).resolve()
        raw, binding = leaf.file_bytes(root, root / _R126_TARGET, retain=True, limit=leaf.MAX_SOURCE_BYTES)
        r126_need(binding["sha256"] == _R126_SOURCE, "B1_SOURCE_CHANGED")
        imports = [line for line in raw.decode("utf-8-sig").splitlines() if line.startswith("import ")]
        r126_need(imports == ["import " + n for n in _R126_PARENTS], "SOURCE_IMPORTS")
        return True, "", target, root / _R126_TARGET
    except (ValueError, OSError) as exc:
        return False, str(exc), "", None


def r126__protected(root, relative, digest):
    parent_file_bytes = _static_native_publication_state.parent_file_bytes
    raw, binding = parent_file_bytes(root, root / relative, retain=True, limit=leaf.MAX_JSON_BYTES)
    r126_need(binding["sha256"] == digest, "FROZEN_INPUT:" + str(relative))
    return leaf.strict_json(raw), binding


def r126__setup_path(root, module):
    return root / ".lake/build/ir" / (module.replace(".", "/") + ".setup.json")


def r126__output(root, module):
    return root / ".lake/build/lib/lean" / (module.replace(".", "/") + ".olean")


def r126__setup_map(value, module):
    r126_need(type(value) is dict and set(value) == {"plugins", "package", "options", "name", "isModule",
                                               "importArts", "dynlibs"}, "SETUP_FIELDS")
    r126_need(value["name"] == module and value["package"] == "FinitePGroups" and value["isModule"] is False
         and value["dynlibs"] == [] and value["plugins"] == [] and
         fresh.canonical_hash(value["options"]) == fresh.canonical_hash(_R126_OPTIONS)
         and type(value["importArts"]) is dict, "SETUP_IDENTITY")
    return value["importArts"]


def r126_verify_setup(root, setup, parents):
    r126_need(tuple(parents) == _R126_PARENTS, "PARENT_ORDER")
    assembled = {}
    for name in _R126_PARENTS:
        inherited = r126__setup_map(parents[name], name)
        r126_need(name not in inherited and _R126_MODULE not in inherited, "SETUP_CYCLE")
        for dependency, groups in inherited.items():
            r126_need(dependency not in assembled or assembled[dependency] == groups, "PARENT_CONFLICT")
            assembled[dependency] = groups
    for name in _R126_PARENTS:
        group = [[str(r126__output(root, name))]]
        r126_need(name not in assembled or assembled[name] == group, "DIRECT_PARENT_CONFLICT")
        assembled[name] = group
    r126_need(r126__setup_map(setup, _R126_MODULE) == assembled, "SETUP_NOT_EXACT_PARENT_UNION")


def r126_trusted_inputs(root, target=_R126_TARGET):
    root = Path(root).resolve()
    spec = r126__derived(target,root)
    if spec is not None:
        parent = _static_scoped_leaf_producer_r12
        return parent.parent_trusted_inputs(root,spec)
    good, reason, _, _ = r126_target_check(root, _R126_TARGET)
    r126_need(good, reason)
    before, before_ref = r126__protected(root, _R126_EVIDENCE + "/before_leaf_native_inputs01.json", _R126_BEFORE)
    after, after_ref = r126__protected(root, _R126_EVIDENCE + "/leaf_b2_failure_observations01.json", _R126_AFTER)
    setup_path = r126__setup_path(root, _R126_MODULE)
    setup, setup_ref = r126__protected(root, setup_path.relative_to(root), _R126_SETUP)
    r126_need(after["actual_target_pieces"] == [setup_ref] and before["target"] == _R126_MODULE, "ORIGINAL_SETUP")
    parent_setup = {}
    for name in _R126_PARENTS:
        p = r126__setup_path(root, name)
        parent_setup[name], _ = r126__protected(root, p.relative_to(root),
                                           before["project_files"][p.relative_to(root).as_posix()]["sha256"])
    r126_verify_setup(root, setup, parent_setup)
    tools = leaf.toolchain(root)
    baseline = {}
    for section in ("project_files", "direct_external_resolved_files", "exact_root_tools_and_lock"):
        for key, item in before[section].items():
            path = root / item["path"]
            parent_file_bytes = _static_native_publication_state.parent_file_bytes
            observed = parent_file_bytes(root, path)[1]
            r126_need(observed["sha256"] == item["sha256"] and observed["bytes"] == item["size"], "PREVIOUS_BYTES:" + key)
            baseline[key] = observed
    # These protected source snapshots used detached package revision IDs.
    manifest = leaf.strict_json(leaf.file_bytes(root, root/"lake-manifest.json", retain=True, limit=1<<20)[0])
    revisions = {m["name"]:m["rev"] for m in manifest["packages"] if m["type"]=="git"}
    r126_need(len(revisions)==len(manifest["packages"]) and revisions==before["package_heads_and_lock"], "PACKAGE_LOCK")
    for package,revision in revisions.items():
        r126_need(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*",package) is not None and re.fullmatch(r"[0-9a-f]{40}",revision),
             "PACKAGE_IDENTITY")
        head = root/".lake/packages"/package/".git/HEAD"
        r126_need(fresh._read_regular(head,nonempty=True).decode("ascii").strip()==revision, "PACKAGE_HEAD:"+package)
    connpath = root / ".coord/state.sqlite"
    with closing(sqlite3.connect(connpath.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        jobs = _original_jobs(root, conn)
    return {"original_before": before_ref, "original_failure": after_ref, "setup": setup_ref,
            "original_jobs": jobs, "source_sha256": _R126_SOURCE, "toolchain": tools,
            "known_inputs_sha256": fresh.canonical_hash(baseline), "package_revisions":revisions}


def r126__map_owner():
    r126_need(paid_maps.checked_owner() is artifact_maps, "MAP_OWNER_SPLIT")
    r126_need(_r126_live_phase_guards is artifact_maps.R126.live_guards
              and _r126_paid_map_context is artifact_maps.R126.phase
              and _r126_paid_independent_budget is artifact_maps.R126.budget
              and _r126_paid_l4_context is artifact_maps.R126.l4, "MAP_CONTEXT_SPLIT")
    return artifact_maps


def r126__paid_batch_provider():
    global _r126_batch_module
    if _r126_batch_module is None:
        path = Path(__file__).resolve().with_name("bounded_paid_input_batch_r126.py")
        raw, binding = leaf.file_bytes(path.parent, path, retain=True)
        r126_need(binding["sha256"] == runtime_sources.pin(path.name), "R126_SHARED_PAID_PROVIDER_ORIGIN")
        runtime_sources.require_current_reader(batch_provider, path, raw)
        r126_need(batch_provider.READER is artifact_maps.R126.reader
                   and batch_provider.CLIENT is artifact_maps.R126.client, "BATCH_PROVIDER_CONTEXT_SPLIT")
        r126_need(batch_provider.paid_maps is paid_maps
             and batch_provider.SharedMaps is paid_maps.LiveMaps,
             "BATCH_MAP_OWNER_ALIAS")
        paid_maps.checked_owner()
        _r126_batch_module = batch_provider
    return _r126_batch_module





def r126__paid_change_reader():
    return r126__map_owner().paid_change_reader()








def r126_outputs_absent(root,target=_R126_TARGET):
    outputs = leaf.paths(root, "CHECK", r126__module(target))[1]
    for part, path in outputs.items():
        fresh._plain_path(path)
        if (target != _R126_TARGET or part != "setup.json"):
            r126_need(not os.path.lexists(path), "TARGET_ALREADY_PRODUCED:" + part)
    return {key: p.relative_to(root).as_posix() for key, p in outputs.items() if target != _R126_TARGET or key != "setup.json"}


def r126__stage(root, bid,target=_R126_TARGET):
    return fresh.fresh_output_dir(root, bid) / (r126__module(target).replace(".", "/") + ".olean")


def r126_command(root, bid, tools,target=_R126_TARGET):
    p = Path(tools["tools"]["lean"]["path"])
    r126_need(p.is_absolute() and p.name.lower() in {"lean", "lean.exe"}, "PINNED_NATIVE_LEAN")
    return [str(p), target, "-o", str(r126__stage(root, bid,target)), "--setup", str(leaf.paths(root,bid,r126__module(target))[0]["setup"]), "--json"]


def r126_grant_owner(root, conn, row, *, direct_output, through=None, prospective=False, module=_R126_MODULE):
    return r126__grant_owner(root, conn, row, direct_output=direct_output, through=through,
                        prospective=prospective, module=module, original_grant=None)


def r126__grant_owner(root, conn, row, *, direct_output, module, through=None, prospective=False, original_grant):
    if direct_output and science.applies(row):
        return science.grant_owner(root, conn, row, direct_output=direct_output, module=module,
                                   through=through, prospective=prospective, original_grant=original_grant)
    return grant_evidence._grant_owner(root, conn, row, direct_output=direct_output, module=module,
                                     through=through, prospective=prospective, original_grant=original_grant)


def r126_verify_single_head(record,pid):
    r126_need(type(record) is dict and record.get("schema")=="DIRECT_LEAF_SINGLE_HEAD_JOB_V1"
         and record.get("initial_members")==[pid] and type(pid) is int and pid>0
         and record.get("flags")==0x2308 and record.get("limit")==2
         and record["owner"]["supervisor_pid"]==pid and record["owner"]["active_process_limit"]==2
         and record["owner"]["kill_on_close"] is True and record["owner"]["limit_flags"]==0x2308 and record["owner"]["breakaway_allowed"] is False
         and record["owner"]["job_handle_inherited"] is False and record["owner"]["job_name"] is None,
         "SINGLE_HEAD_LIMIT_RECEIPT")


def r126__current_map(root, target, inputs, snapshot, pinned, *, initial=False, phase="consumer"):
    client = _r126_batch_module.CLIENT.get() if _r126_batch_module is not None else None
    if client is not None and phase in ("prepare", "finish"):
        result = client.request(phase, target, inputs, snapshot)
        r126_need(result is not None, "R126_COLD_SUBSTITUTION_REFUSED")
        return result
    return r126__map_owner().current_map(artifact_maps.R126, root, target, inputs, snapshot, pinned,
                                         initial=initial, phase=phase)





def r126_publish(root, row, terminal, lock_receipt):
    """Publish one checked inode while the broker still owns its original physical lock."""
    target=row["validated_target"]
    module=r126__module(target)
    root, bid = Path(root).resolve(), row["build_id"]
    r126_need(r126_selected(row["build_kind"],row["validated_target"]) and row["state"]=="RUNNING"
         and row["tokens"]==1 and terminal["terminal"] is True and terminal["inputs_current"] is True
         and terminal["resource_quiescence_qualified"] is True and terminal["child_returncode"]==0,
         "QUALIFIED_BROKER_SETTLEMENT")
    check_lock(root,bid,lock_receipt)
    with closing(sqlite3.connect((root/".coord/state.sqlite").as_uri()+"?mode=ro",uri=True)) as conn:
        conn.row_factory=sqlite3.Row
        owner = r126_grant_owner(root,conn,row,direct_output=True,module=module,
                           through=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    e,_ = leaf.paths(root,bid,module)
    obs = terminal["module_artifact_observation"]
    r126_need(obs["current"] is True and obs["binding"]["path"] == e["output"].relative_to(root).as_posix(), "STAGED_OUTPUT")
    data = leaf.strict_json(leaf.bound(root,obs["binding"],retain=True,limit=leaf.MAX_JSON_BYTES))
    stage,dst = r126__stage(root,bid,target),r126__output(root,module)
    r126_need(data["grant"] == owner, "OWNER_PUBLICATION")
    r126_need(data["original_wait"] == terminal["original_wait"] and data["stage"] == leaf.file_bytes(root,stage)[1]
         and data["output"] == dict(data["stage"],path=dst.relative_to(root).as_posix()), "STAGED_OUTPUT_BINDING")
    publish_path = fresh.fresh_output_dir(root,bid)/"publication.json"
    record = {"schema":"SCOPED_NATIVE_LEAF_PUBLICATION_V1","build_id":bid,"original_wait":terminal["original_wait"],
              "resource_observation":terminal["resource_observation"],"lock":lock_receipt,"output":obs["binding"],
              "stage":data["stage"],"destination":data["output"]}
    raw = leaf.canonical(record)
    if os.path.lexists(publish_path):
        r126_need(leaf.file_bytes(root,publish_path,retain=True,limit=65536)[0]==raw, "FOREIGN_PUBLICATION_INTENT")
    else:
        r126_outputs_absent(root,target)
        leaf.persist(root,publish_path,raw)
    newly_linked = not os.path.lexists(dst)
    if newly_linked:
        os.link(stage,dst)
    fresh._plain_path(dst)
    r126_need(os.path.samefile(stage,dst) and leaf.file_bytes(root,dst)[1] == data["output"], "OUTPUT_PUBLICATION")
    receipt = leaf.file_bytes(root,publish_path)[1]
    batch = _r126_batch_module.ACTIVE.get() if _r126_batch_module is not None else None
    if newly_linked and batch is not None:
        batch.note_publication(bid,receipt,dst)
    return receipt


def r126_batch_module():
    """Return the existing provider state; this does not initialize or qualify it."""
    return _r126_batch_module
