"""Controlled-fault hooks in the existing Main/runner protocol and one observer.

The foreground observer owns its original Popen Main and query/synchronize-only
custody of the original runner. The original Main/runner hooks act only on their
own objects. Observer functions never grant, terminate or settle a build.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import owned_native_records as records
import scoped_native_runtime as runtime
import build_evidence_io as evidence
import build_resource_native as resource_native
import owned_job_fault_contract as faults
import owned_job_production_backend as backend
import owned_job_production_protocol as protocol

ENVIRONMENT_KEY = "FPG_OWNED_JOB_COLD_CUSTODY_V1"
NO_CREDIT = {"proof_kind": "NONE", "mathematical_pass": False,
             "runtime_qualified": False, "baseline_qualified": False}
SUFFIXES = {
    "main_intent": ".fault.main-intent.json", "runner_intent": ".fault.runner-intent.json",
    "parent_observation": ".fault.parent-observation.json",
    "observer_custody": ".cold.observer-custody.json",
    "main_custody": ".cold.main-custody.json",
    "observer_main_wait": ".cold.main-wait.json",
    "observer_runner_wait": ".cold.runner-wait.json",
    "observer_complete": ".cold.observer-complete.json",
    "observer_hold": ".cold.observer-hold.json",
    "orphan_preclose": ".cold.orphan-preclose.json",
    "orphan_teardown": ".cold.orphan-teardown.json",
}


def paths(root, job):
    protocol.validate_job(job)
    base = Path(root).resolve() / ".coord/build_exit" / job["build_id"]
    return {key: Path(str(base) + suffix) for key, suffix in SUFFIXES.items()}


def save(root, path, value):
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    protocol.need(len(raw) < 30000, "FAULT_RECEIPT_OVERSIZE")
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    observed, ref = evidence._ordinary_lean_read(root, path, 29999)
    protocol.need(raw == observed, "FAULT_RECEIPT_READBACK")
    return ref


def read_ref(root, ref):
    protocol.reference(ref)
    raw, actual = evidence._ordinary_lean_read(root, Path(root) / ref["path"], 29999)
    protocol.need(ref == actual, "FAULT_REFERENCE_CHANGED")
    return evidence._ordinary_lean_json(raw.decode("utf-8"))


def read_named(root, job, name):
    path = paths(root, job)[name]
    raw, ref = evidence._ordinary_lean_read(root, path, 29999)
    return evidence._ordinary_lean_json(raw.decode("utf-8")), ref


def same_identity(a, b):
    return all(a.get(k) == b.get(k) for k in ("pid", "creation_filetime_100ns", "image_path"))


def await_message(channel, kind, *, original=None, seconds=30):
    """A bounded permission handshake; never a workload lifetime policy."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = channel.poll()
        if value is not None:
            protocol.need(value["kind"] == kind, "COLD_CUSTODY_MESSAGE_ORDER")
            return value["value"]
        if original is not None:
            protocol.need(original.poll() is None, "COLD_MAIN_EXIT_BEFORE_CUSTODY")
        time.sleep(0.02)
    raise protocol.Refused("COLD_CUSTODY_PERMISSION_TIMEOUT_NO_LEAF")


def join_observer(root, selection, original_runner, context_ref, launch_ref):
    """Called by the real Main before its first JOB_HELD or any leaf creation."""
    faults.validate(selection["value"])
    protocol.need(selection["value"]["case"] == faults.MAIN_LOSS, "COLD_CASE")
    raw = os.environ.pop(ENVIRONMENT_KEY, None)
    protocol.need(type(raw) is str and raw, "FOREGROUND_OBSERVER_REQUIRED")
    channel = protocol.RunnerChannel.from_environment(selection["value"]["job"],
        {protocol.ENVIRONMENT_KEY: raw})
    try:
        launch = read_ref(root, launch_ref)
        context = read_ref(root, context_ref)
        protocol.need(context["engineering_fault"] == selection
             and original_runner.returncode is None
             and launch["supervisor_pid"] == original_runner.pid, "COLD_ORIGINAL_RUNNER")
        channel.channel.send("CUSTODY_OFFER", {"specification": selection["reference"],
            "context": context_ref, "launch": launch_ref,
            "original_runner_handle_in_main": int(original_runner._handle)})
        ready_ref = await_message(channel.channel, "CUSTODY_READY")
        ready = read_ref(root, ready_ref)
        protocol.need(ready["schema"] == "OWNED_JOB_COLD_OBSERVER_CUSTODY_V1"
             and ready["specification"] == selection["reference"]
             and ready["context"] == context_ref and ready["launch"] == launch_ref
             and ready["access"] == backend.ProcessWitness.ACCESS
             and ready["runner_wait_before_leaf"] == 258
             and same_identity(ready["main"], context["main_process_witness"]["identity"])
             and same_identity(ready["runner"], launch["native_identity"]), "COLD_READY_IDENTITY")
        return save(root, paths(root, selection["value"]["job"])["main_custody"], {
            "schema": "OWNED_JOB_COLD_MAIN_CUSTODY_ACK_V1",
            "specification": selection["reference"], "context": context_ref,
            "launch": launch_ref, "observer_custody": ready_ref,
            "before_job_held": True, "observed_at_utc": protocol.utc(), **NO_CREDIT})
    finally:
        channel.close()


def close_observer_handles(owned):
    """Close every acquired observer handle once; never terminate a peer."""
    results = []
    for name in ("channel", "runner_witness", "main_popen"):
        value = owned.pop(name, None)
        if value is None:
            continue
        item = {"role": name, "entered": True, "returned": False}
        try:
            (value._handle.Close if name == "main_popen" else value.close)()
            item["returned"] = True
        except BaseException as exc:
            item["error"] = type(exc).__name__ + ":" + str(exc)[:1000]
        results.append(item)
    return results


def require_current_implementations(root, inputs):
    """Use the actual shared ACT19 loaded-code guard over held source bytes."""
    expected = {ref["path"]: ref for ref in inputs}
    for module in (faults, backend, protocol, sys.modules[__name__]):
        relative = "tools/coordinator/" + module.__name__ + ".py"
        raw, ref = evidence._ordinary_lean_read(root, Path(root) / relative)
        protocol.need(ref == expected.get(relative), "FAULT_HELD_IMPLEMENTATION")
        runtime.require_reader_implementation(module, Path(root) / relative, raw, ref["sha256"])


def pin_originals(root, values):
    """Read the exact transitive originals after true waits, under input guards."""
    pending = list(values)
    pinned = {}
    while pending:
        value = pending.pop()
        if type(value) is dict:
            if set(value) == {"path", "bytes", "sha256"}:
                protocol.reference(value)
                previous = pinned.get(value["path"])
                protocol.need(previous is None or previous == value, "COLD_CONFLICTING_ORIGINAL_REFERENCE")
                if previous is not None:
                    continue
                raw, actual = evidence._ordinary_lean_read(root, Path(root) / value["path"])
                protocol.need(actual == value, "COLD_ORIGINAL_BYTES_CHANGED")
                pinned[value["path"]] = actual
                if value["path"].endswith(".json"):
                    pending.append(evidence._ordinary_lean_json(raw.decode("utf-8")))
            else:
                pending.extend(value.values())
        elif type(value) is list:
            pending.extend(value)
    return [pinned[key] for key in sorted(pinned)]


def observe_main(root, args, selection):
    """One foreground observer lifetime. Never grants, stops or settles a build."""
    faults.validate(selection["value"])
    job = selection["value"]["job"]
    protocol.need(selection["value"]["case"] == faults.MAIN_LOSS
                  and ENVIRONMENT_KEY not in os.environ, "COLD_OBSERVER_SELECTION")
    output = paths(root, job)
    protocol.need(not any(os.path.lexists(p) for p in output.values()), "COLD_FRESH_OUTPUTS")
    command = [str(Path(sys.executable).resolve()), "-B", "-X", "utf8",
        str(Path(root) / "tools/coordinator/coord.py"),
        "--root", str(root), "--db", str(args.db), "build-drain", "--actor", "main",
        "--wait", "--limit", "1", "--owned-job-fault-spec", selection["reference"]["path"],
        "--owned-job-fault-sha256", selection["reference"]["sha256"]]
    channel = protocol.MainChannel(job)
    environment = os.environ.copy()
    environment.pop(protocol.ENVIRONMENT_KEY, None)
    options = {**resource_native.hidden_process_options(), "cwd": str(root),
               "env": environment, "stdin": subprocess.DEVNULL, "shell": False}
    channel.configure_popen(options, environment)
    environment[ENVIRONMENT_KEY] = environment.pop(protocol.ENVIRONMENT_KEY)
    proc = witness = None
    owned = {"channel": channel}
    failure = None
    refs = {}
    main_identity = None
    try:
        before = protocol.utc()
        proc = subprocess.Popen(command, **options)
        owned["main_popen"] = proc
        channel.after_spawn(proc)
        native = backend.NamedJob()
        protocol.need(native.win.WaitForSingleObject(int(proc._handle), 0) == 258,
                      "COLD_ORIGINAL_MAIN_NOT_ALIVE")
        main_identity = native.handle_identity(int(proc._handle), "ORIGINAL_POPEN_MAIN_HANDLE")
        offer = await_message(channel.channel, "CUSTODY_OFFER", original=proc)
        protocol.need(type(offer) is dict and set(offer) == {
            "specification", "context", "launch", "original_runner_handle_in_main"}
            and offer["specification"] == selection["reference"], "COLD_EXACT_OFFER")
        context, launch = read_ref(root, offer["context"]), read_ref(root, offer["launch"])
        protocol.need(context["job"] == job and context["engineering_fault"] == selection
            and launch["context_sha256"] == offer["context"]["sha256"]
            and same_identity(main_identity, context["main_process_witness"]["identity"]),
            "COLD_REAL_MAIN_CONTEXT")
        witness = backend.ProcessWitness.original_runner(proc,
            offer["original_runner_handle_in_main"], launch["native_identity"])
        owned["runner_witness"] = witness
        ready = {"schema": "OWNED_JOB_COLD_OBSERVER_CUSTODY_V1", "job": job,
            "specification": selection["reference"], "context": offer["context"],
            "launch": offer["launch"], "main": main_identity, "runner": witness.identity,
            "original_runner_handle_in_main": offer["original_runner_handle_in_main"],
            "access": backend.ProcessWitness.ACCESS, "runner_wait_before_leaf": 258,
            "inheritable": False, "observer_in_job": False, "job_handles_acquired": 0,
            "main_command": command, "popen_before_utc": before,
            "custody_ready_at_utc": protocol.utc(), **NO_CREDIT}
        refs["custody"] = save(root, output["observer_custody"], ready)
        channel.channel.send("CUSTODY_READY", refs["custody"])
        actual_main = proc.wait()  # Original Popen object; no PID/name fallback.
        refs["main_wait"] = save(root, output["observer_main_wait"], {
            "schema": "OWNED_JOB_COLD_MAIN_WAIT_V1", "custody": refs["custody"],
            "basis": "ORIGINAL_POPEN_MAIN_WAIT", "identity": main_identity,
            "actual_exit_code": actual_main, "wait_result": 0, "observed_at_utc": protocol.utc()})
        waited = None
        while waited is None:
            waited = witness.wait(1000)  # Poll only; no workload kill deadline.
        refs["runner_wait"] = save(root, output["observer_runner_wait"], {
            "schema": "OWNED_JOB_COLD_RUNNER_WAIT_V1", "custody": refs["custody"], **waited})
        preclose, refs["preclose"] = read_named(root, job, "orphan_preclose")
        teardown, refs["teardown"] = read_named(root, job, "orphan_teardown")
        protocol.need(teardown["preclose"] == refs["preclose"]
            and teardown["complete"] is True and preclose["job"] == job, "COLD_ORPHAN_PAIR")
        pinned = pin_originals(root, [preclose, teardown, refs])
        closed = close_observer_handles(owned)
        protocol.need({item["role"] for item in closed} == {"channel", "runner_witness", "main_popen"}
             and all(item["returned"] for item in closed), "COLD_OBSERVER_HANDLE_CLOSE")
        save(root, output["observer_complete"], {
            "schema": "OWNED_JOB_COLD_OBSERVER_COMPLETE_V1", "job": job,
            "specification": selection["reference"], "references": refs,
            "actual_main_exit_code": actual_main,
            "actual_supervisor_exit_code": waited["actual_exit_code"],
            "observer_job_handles": 0, "process_termination_calls": 0,
            "observer_handle_closes": closed, "pinned_originals": pinned,
            "finished_at_utc": protocol.utc(), **NO_CREDIT})
        return 0
    except BaseException as exc:
        failure = type(exc).__name__ + ":" + str(exc)[:1500]
        raise
    finally:
        closed = close_observer_handles(owned)
        if failure is not None or any(not item["returned"] for item in closed):
            try:
                save(root, output["observer_hold"], {"schema": "OWNED_JOB_COLD_OBSERVER_HOLD_V1",
                    "job": job, "specification": selection["reference"], "references": refs,
                    "error": failure, "handle_closes": closed, "resource_terminal": False, **NO_CREDIT})
            except BaseException:
                pass  # The original exception remains observable; no completion is written.


def main_post_go(root, job, state, channel):
    """Main's actual post-GO action, after committed authority and durable custody."""
    selection = channel.engineering
    if selection is None or channel.go is None or state.get("fault_main_action"):
        return
    faults.validate_selection(selection, job, state["context"]["inputs_before"])
    case = selection["value"]["case"]
    if case not in {faults.TRANSPORT_EOF, faults.MAIN_LOSS}:
        return
    protocol.need(channel.phase == "RUNNING" and channel.ack is not None
         and channel.main_witness is not None and channel.main_witness.wait(0) is None,
         "FAULT_AFTER_REAL_GO_WITH_LIVE_MAIN")
    pre_fault = channel.keeper.state()
    protocol.need(channel.proc.poll() is None and pre_fault["empty"] is False
         and pre_fault["accounting"]["ActiveProcesses"] > 0, "FAULT_LIVE_ORIGINAL_JOB_REQUIRED")
    custody_ref = state.get("cold_custody_ref")
    if case == faults.MAIN_LOSS:
        protocol.need(type(custody_ref) is dict, "OBSERVER_CUSTODY_BEFORE_MAIN_SELF_EXIT")
        custody = read_ref(root, custody_ref)
        protocol.need(custody["context"] == state["context_ref"]
             and custody["before_job_held"] is True, "FAULT_EXACT_COLD_CUSTODY")
    save(root, paths(root, job)["main_intent"], {
        "schema": "OWNED_JOB_MAIN_CONTROLLED_FAULT_INTENT_V1", "job": job,
        "specification": selection["reference"], "context": state["context_ref"],
        "main_ack": state["main_ack_ref"], "go": channel.go,
        "main_witness": channel.main_witness_descriptor,
        "cold_custody": custody_ref, "case": case, "pre_fault_job_state": pre_fault,
        "original_runner_wait_pending": True,
        "observed_at_utc": protocol.utc(), **NO_CREDIT})
    state["fault_main_action"] = True
    if case == faults.TRANSPORT_EOF:
        channel.channel.close_write()  # Actual endpoint close; Main remains alive.
    else:
        os._exit(faults.MAIN_EXIT - 0x100000000)


def read_existing(root, job, name):
    path = records._owned_lean_paths(root, job["build_id"])[name]
    raw, ref = evidence._ordinary_lean_read(root, path, 29999)
    return evidence._ordinary_lean_json(raw.decode("utf-8")), ref


def runner_post_go(root, job, channel, native_job, monitor, inputs, go):
    selection = channel.engineering
    if selection is None:
        return
    faults.validate_selection(selection, job, inputs)
    protocol.need(channel.phase == "RUNNING" and native_job.production_go is True
         and go["value"]["ack_sha256"] == channel.ack["reference"]["sha256"]
         and read_ref(root, go["reference"]) == go["value"], "FAULT_REAL_DURABLE_GO")
    case = selection["value"]["case"]
    if case == faults.RESOURCE:
        monitor.activate_controlled_fault(selection, go["value"], inputs)
    elif case == faults.RUNNER_LOSS:
        protocol.need(channel.observe_parent() is None and native_job.state()["empty"] is False,
                      "RUNNER_SELF_EXIT_REQUIRES_LIVE_MAIN_AND_JOB")
        save(root, paths(root, job)["runner_intent"], {
            "schema": "OWNED_JOB_RUNNER_CONTROLLED_FAULT_INTENT_V1", "job": job,
            "case": case, "specification": selection["reference"],
            "main_ack": channel.ack["reference"], "go_return": go["reference"],
            "main_identity": channel.main_witness.identity,
            "observed_at_utc": protocol.utc(), **NO_CREDIT})
        os._exit(faults.RUNNER_EXIT - 0x100000000)


def record_parent_observation(root, job, channel):
    if channel.engineering is None:
        return None
    channel.observe_parent()
    if channel.main_death is None and channel.parent_transport_failure is None:
        return None
    return save(root, paths(root, job)["parent_observation"], {
        "schema": "OWNED_JOB_RUNNER_PARENT_OBSERVATION_V1", "job": job,
        "specification": channel.engineering["reference"],
        "main_death": channel.main_death, "transport_eof": channel.parent_transport_failure,
        "observed_at_utc": protocol.utc(), **NO_CREDIT})


def prepare_orphan(root, job, channel, native_job, record, terminal_ref, parent_ref,
                   monitor, *, resource_verified, outputs_durable):
    """Write the original preclose observation while Job and input guards live."""
    if (channel.engineering is None or channel.engineering["value"]["case"] != faults.MAIN_LOSS
            or channel.main_death is None):
        return None
    chain = record["owned_job"]
    protocol.need(parent_ref is not None and type(record["child_returncode"]) is int
         and record["original_wait"] is not None and chain["native_wait"] is not None
         and chain["head_close"] is not None and chain["main_head_closed"] is None
         and records.owned_heads_closed(read_ref(root, chain["head_close"])["observations"])
         and native_job.process_handle() == 0 and native_job.job > 0
         and native_job.observer.job == native_job.job, "ORPHAN_ORIGINAL_HEAD_WAIT_AND_CLOSE")
    protocol.need(resource_verified and outputs_durable and monitor is not None
         and monitor.record["owned_descendants_quiescent"] is True
         and monitor.record["remaining_descendant_pids"] == []
         and monitor.record["errors"] == [] and chain["resources"] is not None,
         "ORPHAN_COMPLETE_RESOURCE_OUTPUT_OBSERVATION")
    after = read_ref(root, record["inputs_after_ref"])
    protocol.need(after["inputs_after"] == record["subject"]["inputs_before"]
         and after["original_wait"] == record["original_wait"]
         and after["subject_sha256"] == record["subject_sha256"], "ORPHAN_ACTUAL_AFTER_INPUTS")
    origin = {}
    values = {}
    for name in ("context", "supervisor_launch", "prelaunch_authority", "main_job_offer",
                 "main_empty_custody", "main_custody", "main_ack"):
        values[name], origin[name] = read_existing(root, job, name)
    faults.context_fields(values["context"])
    protocol.need(values["context"]["engineering_fault"] == channel.engineering
         and same_identity(channel.main_death["identity"],
                           values["context"]["main_process_witness"]["identity"])
         and channel.main_death["wait_result"] == 0
         and channel.main_death["actual_exit_code"] == faults.MAIN_EXIT
         and chain["go_return"] is not None and chain["main_ack"] == origin["main_ack"],
         "ORPHAN_ORIGINAL_MAIN_DEATH_AFTER_GO")
    custody, custody_ref = read_named(root, job, "main_custody")
    protocol.need(custody["context"] == origin["context"] and custody["before_job_held"] is True,
                  "ORPHAN_INDEPENDENT_RUNNER_CUSTODY")
    final = native_job.state()
    records._owned_lean_decode_state(final, job_handle=native_job.job, duplicated=False, empty=True)
    legacy = read_ref(root, terminal_ref)
    protocol.need(legacy["verified_empty"] is False and record["resource_quiescence_qualified"] is False,
                  "ORPHAN_MUST_NOT_REPAIR_NORMAL_TERMINAL")
    intent, intent_ref = read_named(root, job, "main_intent")
    protocol.need(intent["case"] == faults.MAIN_LOSS and intent["context"] == origin["context"],
                  "ORPHAN_CONTROLLED_MAIN_INTENT")
    preclose = save(root, paths(root, job)["orphan_preclose"], {
        "schema": "OWNED_JOB_ORPHAN_PRECLOSE_V1", "job": job,
        "specification": channel.engineering["reference"], "origin": origin,
        "cold_custody": custody_ref, "parent_observation": parent_ref,
        "normal_terminal": terminal_ref, "fault_intent": intent_ref, "subject_sha256": record["subject_sha256"],
        "actual_child_exit_code": record["child_returncode"], "inputs_after": record["inputs_after_ref"],
        "original_job_handle": native_job.job, "final_job_state": final,
        "original_job_and_input_guards_held": True, "normal_terminal_verified_empty": False,
        "observed_at_utc": protocol.utc(), **NO_CREDIT})
    close_errors = native_job.close_after_zero()
    native_job.observer.job = 0
    protocol.need(close_errors == [] and native_job.job == 0, "ORPHAN_ORIGINAL_JOB_CLOSE")
    return {"preclose": preclose, "job_handle_closed": True, "channel_closed": False,
            "main_witness_closed": False, "specification": channel.engineering["reference"]}


def finish_orphan(root, job, pending, rc):
    """Called only after body/ExitStack return and original metadata/.rc fsync."""
    protocol.need(pending["job_handle_closed"] is True and pending["channel_closed"] is True
         and pending["main_witness_closed"] is True, "ORPHAN_TEARDOWN_INCOMPLETE")
    metadata, metadata_ref = read_existing(root, job, "metadata")
    rc_path = records._owned_lean_paths(root, job["build_id"])["rc"]
    raw, rc_ref = evidence._ordinary_lean_read(root, rc_path, 128)
    protocol.need(raw == str(rc).encode("ascii") and metadata["returncode"] == rc
         and metadata["subject"]["job"] == job and metadata["state"] == "FINISHED"
         and metadata["resource_quiescence_qualified"] is False
         and metadata["runtime_qualified"] is False and metadata["baseline_qualified"] is False,
         "ORPHAN_ORIGINAL_FINAL_METADATA_RC")
    return save(root, paths(root, job)["orphan_teardown"], {
        "schema": "OWNED_JOB_ORPHAN_TEARDOWN_V1", "job": job,
        "specification": pending["specification"], "preclose": pending["preclose"],
        "original_job_handle_closed": True, "main_witness_closed": True,
        "private_channel_closed": True, "input_guards_closed": True,
        "postclose_job_query": None, "complete": True,
        "final_files": {"metadata": metadata_ref, "rc": rc_ref},
        "finished_at_utc": protocol.utc(), **NO_CREDIT})
