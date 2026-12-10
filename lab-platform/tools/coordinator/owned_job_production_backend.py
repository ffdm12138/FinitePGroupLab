"""Production-sized primitives for the retained named Windows Job.

This file is not installed and is not a production launch entry point. It must
be called only by the official Broker's new versioned synchronous protocol.
It neither grants authority nor writes the database, acknowledgements, locks,
or mathematical receipts. Those remain with the Main protocol adapter.

The installed prospective controller and its old evidence remain unchanged.
"""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess

from owned_job_controller import NamedJob, ROOT, need
import arch2_job_members as native
import build_resource_native as resources


SCHEMA = "OWNED_NAMED_JOB_NATIVE_BACKEND_V1"
NATIVE_WAIT_BASIS = "ORIGINAL_CREATEPROCESS_HANDLE_WAIT"
DUPLICATE_WAIT_BASIS = "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE_WAIT"
QUERY_SCHEMA = "OWNED_NAMED_JOB_QUERY_V1"


class ProductionNamedJob(NamedJob):
    """A workload Job whose retaining controller remains outside that Job.

    Main must bind the returned launch identity and a duplicated original Job
    handle before issuing ACK. This class deliberately cannot issue that ACK.
    The calling adapter must persist the ACK, recheck its current build,
    owner/attempt/fence, original lock and exact inputs, and only then call
    resume_after_main_ack(). It must not expose these primitives as a CLI.
    """

    def __init__(self):
        super().__init__()
        self.production_budget = None
        self.production_capacity = None
        self.production_owner = None
        self.production_identity = None
        self.production_go = False
        self.actual_wait = None
        self.main_job_custody = None

    def prepare_production(self, streams, budget, name):
        need(self.production_budget is None, "PRODUCTION_JOB_ALREADY_PREPARED")
        actual = resources.load_budget(ROOT)
        need(actual is not None and budget == actual, "PRODUCTION_CURRENT_RESOURCE_POLICY")
        need(budget["MAX_DURATION_SECONDS"] == 0, "PRODUCTION_WALLCLOCK_POLICY")
        need(budget["RESERVE_PHYSICAL_BYTES"] >= 3 << 30,
             "PRODUCTION_PHYSICAL_RESERVE")
        need(budget["RESERVE_COMMIT_BYTES"] >= 4 << 30,
             "PRODUCTION_COMMIT_RESERVE")
        need(budget["RESERVE_DISK_BYTES"] >= 2 << 30,
             "PRODUCTION_DISK_RESERVE")
        need(resources.budget_reason(budget, self.observer.host(ROOT)) is None,
             "PRODUCTION_RESOURCE_PRECHECK")
        # The shared primitive creates the unique Job and restricted stdio
        # handle list. No process exists yet. Its fixture memory caps are
        # replaced by the current production caps before CreateProcessW.
        owner = super().prepare_named(streams, budget, name)
        limits = self.observer.LIMITS()
        limits.basic.flags = owner["limit_flags"]
        limits.basic.active_limit = budget["MAX_PROCESSES"]
        limits.process_memory = budget["MAX_PROCESS_PRIVATE_BYTES"]
        limits.job_memory = budget["MAX_JOB_PRIVATE_BYTES"]
        self._ok(self.k.SetInformationJobObject(self.job, 9, self.c.byref(limits),
                                              self.c.sizeof(limits)),
                 "SetProductionOwnedJobLimits")
        self.production_budget = dict(budget)
        self.production_capacity = budget["MAX_PROCESSES"]
        owner = dict(owner, backend_schema=SCHEMA,
                     active_limit=int(limits.basic.active_limit),
                     process_memory_limit=int(limits.process_memory),
                     job_memory_limit=int(limits.job_memory),
                     production_ack_required=True)
        self.production_owner = owner
        return dict(owner)

    def launch_production_suspended(self, argv, environment, cwd):
        """Launch already-adjudicated argv; do not evaluate it through a shell."""
        need(self.production_budget is not None and not self.started,
             "PRODUCTION_PREPARE_OR_START_STATE")
        need(type(self.main_job_custody) is dict
             and self.main_job_custody.get("schema") == "OWNED_JOB_MAIN_EMPTY_CUSTODY_ACK_V1"
             and self.main_job_custody.get("job_name") == self.name
             and self.main_job_custody.get("go_authorized") is False,
             "MAIN_MUST_RETAIN_ORIGINAL_JOB_BEFORE_CREATEPROCESS")
        need(Path(cwd).resolve() == ROOT, "PRODUCTION_PROJECT_ROOT")
        need(isinstance(argv, list) and argv
             and all(isinstance(x, str) and "\0" not in x for x in argv),
             "PRODUCTION_ARGV")
        need(Path(argv[0]).is_absolute() and Path(argv[0]).is_file(),
             "PRODUCTION_ABSOLUTE_EXECUTABLE")
        need(isinstance(environment, dict)
             and environment.get("LEAN_NUM_THREADS") == "1"
             and all(isinstance(k, str) and isinstance(v, str)
                     and "\0" not in k and "\0" not in v and "=" not in k
                     for k, v in environment.items()), "PRODUCTION_ENVIRONMENT")
        need(len({key.upper() for key in environment}) == len(environment),
             "PRODUCTION_DUPLICATE_ENVIRONMENT_KEY")
        need(resources.load_budget(ROOT) == self.production_budget,
             "PRODUCTION_POLICY_CHANGED_BEFORE_LAUNCH")
        need(resources.budget_reason(self.production_budget, self.observer.host(ROOT)) is None,
             "PRODUCTION_RESOURCE_CHANGED_BEFORE_LAUNCH")
        c = self.c
        command = c.create_unicode_buffer(subprocess.list2cmdline(argv))
        block = c.create_unicode_buffer("\0".join(
            k + "=" + v for k, v in sorted(environment.items(), key=lambda x: x[0].upper())
        ) + "\0\0")
        self.values.extend([command, block])
        self.create_entered = True
        result = self.k.CreateProcessW(
            argv[0], command, None, None, True, self.launch_flags,
            c.cast(block, c.c_void_p), str(ROOT),
            c.cast(c.byref(self.si), self.k.CreateProcessW.argtypes[8]),
            c.byref(self.pi))
        self.create_return = int(result)
        self._ok(result, "CreateProductionSuspendedInNamedJob")
        self.started = True
        identity = self.identity()
        need(identity["is_process_in_this_job"], "PRODUCTION_ATOMIC_MEMBERSHIP")
        need(self.wait(0) is None, "PRODUCTION_HEAD_ALREADY_EXITED")
        self.production_identity = dict(identity)
        return dict(identity)

    def state(self):
        need(self.production_capacity is not None, "PRODUCTION_JOB_UNPREPARED")
        raw = self.query()
        decoded = native.decode_query(raw)
        pids = self.observer.members(self.production_capacity)
        return {"raw_query": raw, "accounting": decoded["accounting"],
                "limits": decoded["limits"], "member_pids": pids,
                "empty": decoded["accounting"]["ActiveProcesses"] == 0 and pids == []}

    def wait(self, ms):
        actual = super().wait(ms)
        if actual is not None:
            need(self.actual_wait is None or self.actual_wait == actual,
                 "PRODUCTION_ORIGINAL_WAIT_CHANGED")
            self.actual_wait = actual
        return actual

    def wait_receipt(self):
        need(type(self.actual_wait) is int, "PRODUCTION_WAIT_NOT_OBSERVED")
        identity = self.production_identity
        need(type(identity) is dict, "PRODUCTION_WAIT_IDENTITY_MISSING")
        return {"schema": "OWNED_JOB_ORIGINAL_NATIVE_WAIT_V1",
                "basis": NATIVE_WAIT_BASIS,
                "pid": identity["pid"],
                "creation_filetime_100ns": identity["creation_filetime_100ns"],
                "actual_child_exit_code": self.actual_wait,
                "returncode_kind": "ACTUAL_CHILD_EXIT"}

    def sample(self):
        need(self.production_capacity is not None, "PRODUCTION_JOB_UNPREPARED")
        sample = self.observer.host(ROOT)
        sample.update(self.observer.job_sample(self.production_capacity))
        return sample

    def resume_after_main_ack(self, checked_identity, persist_go_intent, validate_ack):
        """The adapter supplies the official ACK validator, not a boolean flag.

        validate_ack must re-open and validate the Main-issued ACK under its
        guarded handles and current official authority. Its receipt is written
        durably by persist_go_intent before ResumeThread. Callers still need a
        separate durable GO-return receipt. Neither callback is supplied by
        the workload, a task file, a Worker, or command-line input.
        """
        need(self.production_identity is not None and not self.production_go,
             "PRODUCTION_GO_STATE")
        current = self.identity()
        keys = ("pid", "creation_filetime_100ns", "thread_id", "image_path",
                "is_process_in_this_job", "job_handle")
        need(all(checked_identity.get(k) == self.production_identity[k] == current[k]
                 for k in keys), "PRODUCTION_GO_NATIVE_IDENTITY")
        need(self.wait(0) is None, "PRODUCTION_GO_HEAD_EXITED")
        need(resources.load_budget(ROOT) == self.production_budget,
             "PRODUCTION_GO_POLICY_CHANGED")
        need(resources.budget_reason(self.production_budget, self.sample()) is None,
             "PRODUCTION_GO_RESOURCE_PRECHECK")
        checked_ack = validate_ack()
        need(isinstance(checked_ack, dict) and checked_ack,
             "PRODUCTION_OFFICIAL_ACK_MISSING")
        go_intent_ref = persist_go_intent(checked_ack, current)
        need(isinstance(go_intent_ref, dict) and go_intent_ref,
             "PRODUCTION_GO_INTENT_NOT_DURABLE")
        # Durability can take time. Re-read the actual ACK/current authority
        # and private-pipe liveness after it, immediately before ResumeThread.
        need(validate_ack() == checked_ack, "PRODUCTION_ACK_CHANGED_AFTER_GO_INTENT")
        after_intent = self.identity()
        need(all(after_intent.get(k) == current[k] for k in keys),
             "PRODUCTION_HEAD_CHANGED_AFTER_GO_INTENT")
        need(self.wait(0) is None, "PRODUCTION_HEAD_EXITED_AFTER_GO_INTENT")
        prior = self.k.ResumeThread(self.pi.hThread)
        need(prior == 1, "PRODUCTION_RESUME_SUSPEND_COUNT")
        self.production_go = True
        return {"resume_previous_suspend_count": int(prior),
                "go_intent_reference": go_intent_ref, "identity": current}

    def stop_only_this_job(self, exit_code):
        """Issue stop using a handle compared to the retained original object.

        This return alone never certifies wait, emptiness or safe accounting.
        The adapter must persist original native waits and query the exact Job
        until empty (or record UNKNOWN); it must retain original errors.
        """
        need(type(exit_code) is int and 0 <= exit_code < 2**32,
             "PRODUCTION_STOP_EXIT_CODE")
        handle = self.reopen(self.name)
        try:
            self._ok(self.k.TerminateJobObject(handle, exit_code),
                     "TerminateOnlyProductionOwnedJob")
        finally:
            self.win.CloseHandle(handle)


class RetainedMainJob(NamedJob):
    """Main custody obtained only from the original Popen supervisor handle.

    There is no PID-opening fallback. Job-name lookup is only a comparison
    against the already duplicated original object. The duplicate leaf handle
    is retained separately and is never labelled an original Popen wait.
    """

    def __init__(self, original_popen, offer):
        super().__init__()
        self.leaf = 0
        self.leaf_verified = False
        self.receipt = None
        self.actual_wait = None
        self.capacity = int(offer["owner"]["active_limit"])
        self.name = offer["owner"]["job_name"]
        self.job_offer = offer
        self.closed = False
        need(isinstance(original_popen, subprocess.Popen), "MAIN_ORIGINAL_POPEN_REQUIRED")
        source = int(original_popen._handle)
        need(source > 0 and self.win.WaitForSingleObject(source, 0) == 258,
             "MAIN_SUPERVISOR_ALREADY_EXITED")
        identity = self.handle_identity(source, "ORIGINAL_POPEN_SUPERVISOR_HANDLE")
        need(identity["pid"] == original_popen.pid, "MAIN_SUPERVISOR_HANDLE_PID")
        self._signature("DuplicateHandle", [self.w.HANDLE, self.w.HANDLE,
            self.w.HANDLE, self.c.POINTER(self.w.HANDLE), self.w.DWORD,
            self.w.BOOL, self.w.DWORD], self.w.BOOL)
        try:
            self.job = self._duplicate(source, offer["original_job_handle"])
            self.observer.job = self.job
            compared = self.reopen(self.name)
            self.win.CloseHandle(compared)
            main_member = self.w.BOOL()
            supervisor_member = self.w.BOOL()
            self._ok(self.k.IsProcessInJob(self.k.GetCurrentProcess(), self.job,
                self.c.byref(main_member)), "MainOutsideWorkloadJob")
            self._ok(self.k.IsProcessInJob(source, self.job,
                self.c.byref(supervisor_member)), "SupervisorOutsideWorkloadJob")
            need(not main_member.value and not supervisor_member.value,
                 "MAIN_OR_SUPERVISOR_INSIDE_WORKLOAD_JOB")
            state = self.state()
            need(state["empty"] and state["accounting"]["TotalProcesses"] == 0,
                 "MAIN_JOB_NOT_EMPTY_BEFORE_LEAF_CREATION")
            need(state["limits"]["LimitFlags"] == offer["owner"]["limit_flags"],
                 "MAIN_JOB_LIMIT_FLAGS_CHANGED")
            self._check_extended_limits(offer["owner"])
            self.receipt = {"schema": "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1",
                "basis": "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR",
                "supervisor": identity,
                "job_name": self.name, "original_job_handle_in_supervisor":
                    offer["original_job_handle"], "main_job_handle": self.job,
                "same_named_job_object": True,
                "main_in_workload_job": False, "supervisor_in_workload_job": False,
                "duplicated_handles_inheritable": False, "initial_state": state}
        except BaseException:
            # If a verified duplicate already exists it remains this same
            # kernel object. Closing Main's copy leaves runner's original
            # custody intact; the caller also closes its control pipe.
            self.close()
            raise

    def _check_extended_limits(self, owner):
        budget = resources.load_budget(ROOT)
        need(budget is not None and owner["limit_flags"] == 0x2308
             and owner["active_limit"] == budget["MAX_PROCESSES"]
             and owner["process_memory_limit"] == budget["MAX_PROCESS_PRIVATE_BYTES"]
             and owner["job_memory_limit"] == budget["MAX_JOB_PRIVATE_BYTES"],
             "MAIN_CURRENT_POLICY_LIMITS")
        limits = self.observer.LIMITS()
        returned = self.w.DWORD()
        self._ok(self.k.QueryInformationJobObject(self.job, 9, self.c.byref(limits),
            self.c.sizeof(limits), self.c.byref(returned)), "MainExtendedJobLimits")
        need(returned.value == self.c.sizeof(limits)
             and int(limits.basic.flags) == owner["limit_flags"]
             and int(limits.basic.active_limit) == owner["active_limit"]
             and int(limits.process_memory) == owner["process_memory_limit"]
             and int(limits.job_memory) == owner["job_memory_limit"],
             "MAIN_EXACT_PRODUCTION_JOB_LIMITS")

    def attach_leaf(self, original_popen, offer):
        need(self.leaf == 0 and self.receipt["schema"] == "OWNED_JOB_MAIN_EMPTY_CUSTODY_V1",
             "MAIN_LEAF_ALREADY_ATTACHED")
        need(offer["owner"] == self.job_offer["owner"]
             and offer["original_job_handle"] == self.job_offer["original_job_handle"],
             "MAIN_JOB_CHANGED_BEFORE_LEAF_OFFER")
        source = int(original_popen._handle)
        supervisor = self.handle_identity(source, "ORIGINAL_POPEN_SUPERVISOR_HANDLE")
        need(all(supervisor[k] == self.receipt["supervisor"][k] for k in
             ("pid", "creation_filetime_100ns", "image_path")),
             "MAIN_ORIGINAL_SUPERVISOR_CHANGED")
        compared = self._duplicate(source, offer["original_job_handle"])
        try:
            need(self.base.CompareObjectHandles(self.job, compared),
                 "MAIN_REMOTE_JOB_HANDLE_REUSED")
        finally:
            self.win.CloseHandle(compared)
        self.leaf = self._duplicate(source, offer["original_process_handle"])
        observed = self.leaf_identity()
        expected = offer["identity"]
        need(all(observed[k] == expected[k] for k in
             ("pid", "creation_filetime_100ns", "image_path")),
             "MAIN_DUPLICATED_LEAF_IDENTITY_CHANGED")
        need(self.wait(0) is None, "MAIN_SUSPENDED_LEAF_EXITED")
        state = self.state()
        need(state["accounting"]["ActiveProcesses"] == 1
             and state["member_pids"] == [expected["pid"]],
             "MAIN_PRE_ACK_EXACT_SUSPENDED_MEMBER")
        self._check_extended_limits(offer["owner"])
        self.receipt = {"schema": "OWNED_JOB_MAIN_CUSTODY_V1",
            "basis": "DUPLICATE_HANDLE_FROM_ORIGINAL_POPEN_SUPERVISOR",
            "empty_custody": self.receipt, "supervisor": supervisor, "leaf": observed,
            "job_name": self.name, "original_job_handle_in_supervisor":
                offer["original_job_handle"], "main_job_handle": self.job,
            "original_process_handle_in_supervisor": offer["original_process_handle"],
            "main_process_handle": self.leaf, "same_named_job_object": True,
            "main_in_workload_job": False, "supervisor_in_workload_job": False,
            "duplicated_handles_inheritable": False, "initial_state": state}
        self.leaf_verified = True
        return self.receipt

    def _duplicate(self, source, handle):
        need(type(handle) is int and handle > 0, "MAIN_REMOTE_HANDLE_REQUIRED")
        target = self.w.HANDLE()
        self._ok(self.k.DuplicateHandle(source, handle, self.k.GetCurrentProcess(),
            self.c.byref(target), 0, False, 2), "DuplicateOriginalSupervisorHandle")
        return int(target.value)

    def leaf_identity(self):
        need(self.leaf > 0 and self.job > 0, "MAIN_RETAINED_HANDLES_REQUIRED")
        value = self.handle_identity(self.leaf,
            "DUPLICATE_OF_ORIGINAL_CREATEPROCESS_HANDLE")
        member = self.w.BOOL()
        self._ok(self.k.IsProcessInJob(self.leaf, self.job, self.c.byref(member)),
                 "MainExactLeafJobMembership")
        need(bool(member.value), "MAIN_LEAF_NOT_IN_EXACT_JOB")
        value["is_process_in_this_job"] = True
        return value

    def wait(self, ms):
        need(self.leaf > 0, "MAIN_ORIGINAL_LEAF_DUPLICATE_MISSING")
        code = self.win.WaitForSingleObject(self.leaf, ms)
        if code == 258:
            return None
        need(code == 0, "MAIN_DUPLICATE_LEAF_WAIT_UNKNOWN")
        actual = int(self.win.GetExitCodeProcess(self.leaf))
        need(self.actual_wait is None or self.actual_wait == actual,
             "MAIN_DUPLICATE_LEAF_WAIT_CHANGED")
        self.actual_wait = actual
        return actual

    def state(self):
        # The inherited API obtains the bytes; replace its original-owner
        # label before exporting them. Decoding happens before relabelling.
        raw = super().query()
        decoded = native.decode_query(raw)
        raw = dict(raw, schema=QUERY_SCHEMA,
                   basis="DUPLICATE_OF_ORIGINAL_CREATEJOB_HANDLE")
        pids = self.observer.members(self.capacity)
        return {"raw_query": raw, "accounting": decoded["accounting"],
                "limits": decoded["limits"], "member_pids": pids,
                "empty": decoded["accounting"]["ActiveProcesses"] == 0 and pids == []}

    def stop_only_this_job(self, exit_code):
        need(type(exit_code) is int and 0 <= exit_code < 2**32,
             "MAIN_STOP_EXIT_CODE")
        compared = self.reopen(self.name)
        try:
            self._ok(self.k.TerminateJobObject(compared, exit_code),
                     "TerminateMainRetainedExactJob")
        finally:
            self.win.CloseHandle(compared)

    def close_leaf_after_durable_wait(self):
        need(type(self.actual_wait) is int, "MAIN_CLOSE_BEFORE_ACTUAL_WAIT")
        if self.leaf:
            handle, self.leaf = self.leaf, 0
            self.win.CloseHandle(handle)

    def close(self):
        if self.closed:
            return
        self.closed = True
        first = None
        for field in ("leaf", "job"):
            handle = getattr(self, field)
            setattr(self, field, 0)
            if field == "job":
                self.observer.job = 0
            if handle:
                try:
                    self.win.CloseHandle(handle)
                except BaseException as exc:
                    first = first or exc
        if first is not None:
            raise first



class ProcessWitness:
    """Query/synchronize custody of a real original process object; never PID-open."""

    ACCESS = 0x00101000

    def __init__(self, handle, basis, *, expected=None, _native=None):
        need(type(handle) is int and handle > 0, "PROCESS_WITNESS_HANDLE")
        self.native = _native
        self.handle, self.basis, self.actual_wait = handle, basis, None
        try:
            self.native = self.native or NamedJob()
            self.native._signature("SetHandleInformation",
                [self.native.w.HANDLE, self.native.w.DWORD, self.native.w.DWORD], self.native.w.BOOL)
            self.native._ok(self.native.k.SetHandleInformation(handle, 1, 0),
                            "ProcessWitnessNoninheritable")
            need(self.native.win.WaitForSingleObject(handle, 0) == 258, "PROCESS_WITNESS_NOT_ALIVE")
            self.identity = self.native.handle_identity(handle, basis)
            if expected is not None:
                need(all(self.identity.get(k) == expected.get(k)
                         for k in ("pid", "creation_filetime_100ns", "image_path")), "PROCESS_WITNESS_IDENTITY")
            flags = self.native.w.DWORD()
            self.native._ok(self.native.k.GetHandleInformation(handle, self.native.c.byref(flags)),
                            "ProcessWitnessFlags")
            need(flags.value & 1 == 0, "PROCESS_WITNESS_INHERITANCE")
        except BaseException:
            if self.native is not None:
                self.close()
            elif type(handle) is int and handle > 0:
                subprocess._winapi.CloseHandle(handle)
                self.handle = 0
            raise

    @classmethod
    def duplicate(cls, source_process, original_handle, basis, *, expected=None):
        native = NamedJob()
        native._signature("DuplicateHandle", [native.w.HANDLE, native.w.HANDLE,
            native.w.HANDLE, native.c.POINTER(native.w.HANDLE), native.w.DWORD,
            native.w.BOOL, native.w.DWORD], native.w.BOOL)
        target = native.w.HANDLE()
        native._ok(native.k.DuplicateHandle(source_process, original_handle,
            native.k.GetCurrentProcess(), native.c.byref(target), cls.ACCESS, False, 0),
            "DuplicateQuerySynchronizeOriginalProcess")
        handle = int(target.value)
        return cls(handle, basis, expected=expected, _native=native)

    @classmethod
    def current_main(cls):
        native = NamedJob()
        return cls.duplicate(native.k.GetCurrentProcess(), native.k.GetCurrentProcess(),
                             "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE")

    @classmethod
    def original_runner(cls, original_main_popen, remote_original_runner_handle, identity):
        need(isinstance(original_main_popen, subprocess.Popen)
             and original_main_popen.returncode is None, "OBSERVER_ORIGINAL_MAIN_POPEN")
        need(type(remote_original_runner_handle) is int and remote_original_runner_handle > 0,
             "OBSERVER_ORIGINAL_RUNNER_HANDLE")
        native = NamedJob()
        need(native.win.WaitForSingleObject(int(original_main_popen._handle), 0) == 258,
             "OBSERVER_MAIN_MUST_BE_ALIVE_FOR_CUSTODY")
        return cls.duplicate(int(original_main_popen._handle), remote_original_runner_handle,
            "DUPLICATE_OF_ORIGINAL_POPEN_SUPERVISOR_HANDLE", expected=identity)

    def wait(self, milliseconds=0):
        need(self.handle > 0 and type(milliseconds) is int and 0 <= milliseconds <= 0xFFFFFFFF,
             "PROCESS_WITNESS_WAIT_INPUT")
        status = self.native.win.WaitForSingleObject(self.handle, milliseconds)
        if status == 258:
            need(self.actual_wait is None, "SIGNALED_PROCESS_BECAME_ALIVE")
            return None
        need(status == 0, "PROCESS_WITNESS_WAIT_UNCONFIRMED")
        actual = int(self.native.win.GetExitCodeProcess(self.handle))
        need(self.actual_wait is None or self.actual_wait == actual, "PROCESS_EXIT_CHANGED")
        self.actual_wait = actual
        return {"basis": self.basis + "_WAIT", "identity": self.identity,
                "wait_result": 0, "actual_exit_code": actual,
                "observed_at_utc": datetime.now(timezone.utc).isoformat()}

    def main_descriptor(self):
        need(self.basis == "DUPLICATED_CURRENT_MAIN_PROCESS_HANDLE"
             and self.wait(0) is None, "MAIN_WITNESS_ALIVE_BEFORE_LAUNCH")
        return {"schema": "OWNED_JOB_MAIN_PROCESS_WITNESS_V1", "basis": self.basis,
                "access": self.ACCESS, "identity": self.identity, "wait_before_launch": 258,
                "inherited_to_runner": True, "runner_sets_noninheritable": True}

    def close(self):
        if self.handle:
            handle, self.handle = self.handle, 0
            self.native.win.CloseHandle(handle)
