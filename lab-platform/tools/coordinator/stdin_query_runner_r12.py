"""Windows supervision shared by the two validated, resource-locked stdin callers."""
import shutil
import os
from pathlib import Path
import subprocess
import tempfile
import time

if __package__:
    from . import arch2_job_members as native, build_resources as resources
else:
    import arch2_job_members as native, build_resources as resources


class NotStarted(OSError):
    """No child was created."""


class MissingExecutable(NotStarted):
    """The fixed executable disappeared before CreateProcessW could start it."""


class QueryStopped(RuntimeError):
    """Observed the original head signal and zero active Job members."""

    def __init__(self, reason, rc, out, err):
        super().__init__(reason)
        self.native_returncode, self.stdout, self.stderr = rc, out, err


class QueryTimeout(subprocess.TimeoutExpired):
    def __init__(self, cmd, timeout, rc, out, err):
        super().__init__(cmd, timeout, output=out, stderr=err)
        self.native_returncode = rc


class _QueryJob(native._WindowsJob):
    def __init__(self):
        super().__init__()
        self.observer = resources.WindowsNative()
        self._signature("TerminateJobObject", [self.w.HANDLE, self.w.UINT], self.w.BOOL)

    def prepare_query(self, streams, budget):
        c, w = self.c, self.w
        self.job = int(self.k.CreateJobObjectW(None, None) or 0)
        self._ok(self.job, "CreateJobObjectW")
        obs = self.observer
        obs.job = self.job  # Borrowed observation handle. Only this owner closes it.
        limits = obs.LIMITS()
        limits.basic.flags = 0x2000 | 0x100 | 0x200 | 0x8  # kill on close, memory, active processes
        limits.basic.active_limit = budget["MAX_PROCESSES"]
        limits.process_memory = budget["MAX_PROCESS_PRIVATE_BYTES"]
        limits.job_memory = budget["MAX_JOB_PRIVATE_BYTES"]
        obs.ok(obs.k.SetInformationJobObject(self.job, 9, c.byref(limits), c.sizeof(limits)),
               "SetQueryJobLimits")
        handles = []
        for stream in streams:
            os.set_inheritable(stream.fileno(), True)
            handles.append(self.msvcrt.get_osfhandle(stream.fileno()))
        size = c.c_size_t()
        initial = self.k.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
        if initial or not 0 < size.value <= 1024 * 1024:
            raise OSError("QUERY_ATTRIBUTE_SIZE")
        self.attributes = c.create_string_buffer(size.value)
        self._ok(self.k.InitializeProcThreadAttributeList(self.attributes, 2, 0, c.byref(size)),
                 "InitializeProcThreadAttributeList")
        self.attributes_initialized = True
        for key, value in ((native.JOB_LIST, (w.HANDLE * 1)(self.job)),
                           (native.HANDLE_LIST, (w.HANDLE * 3)(*handles))):
            self.values.append(value)
            self._ok(self.k.UpdateProcThreadAttribute(self.attributes, 0, key, value, c.sizeof(value),
                                                       None, None), "SetQueryAttribute")
        start = self.si.StartupInfo
        options = resources.hidden_process_options()
        start.cb = c.sizeof(self.SX)
        start.dwFlags = native.STARTF_USESTDHANDLES | options["startupinfo"].dwFlags
        start.wShowWindow = options["startupinfo"].wShowWindow
        start.hStdInput, start.hStdOutput, start.hStdError = handles
        self.si.lpAttributeList = c.cast(self.attributes, c.c_void_p)
        return native.CREATION_FLAGS | options["creationflags"]

    def launch_query(self, cmd, root, flags):
        c = self.c
        command = c.create_unicode_buffer(subprocess.list2cmdline(cmd))
        env = dict(os.environ, LEAN_NUM_THREADS="1")
        block = c.create_unicode_buffer("\0".join(k + "=" + v for k, v in
            sorted(env.items(), key=lambda item: item[0].upper())) + "\0\0")
        self.create_entered = True
        returned = self.k.CreateProcessW(cmd[0], command, None, None, True, flags, block, str(root),
            c.cast(c.byref(self.si), self.k.CreateProcessW.argtypes[8]), c.byref(self.pi))
        self.create_return = int(returned)
        self._ok(returned, "CreateHiddenQueryInJob")

    def wait_head(self, milliseconds):
        status = self.win.WaitForSingleObject(self.process_handle(), milliseconds)
        if status == 258:
            return None
        if status != 0:
            raise OSError("QUERY_HEAD_WAIT_UNKNOWN")
        return self.win.GetExitCodeProcess(self.process_handle())

    def drained(self, budget, grace):
        deadline = time.monotonic() + grace
        while True:
            accounting = native.decode_query(self.query())["accounting"]
            if not accounting["ActiveProcesses"] and not self.observer.members(budget["MAX_PROCESSES"]):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(.015)

    def stop_and_wait(self, budget, observed_rc):
        total = native.decode_query(self.query())["accounting"]["TotalProcesses"]
        handles = []
        try:
            for pid in self.observer.members(budget["MAX_PROCESSES"]):
                handle = self.observer.k.OpenProcess(0x1000 | 0x100000, False, pid)
                if not handle and self.c.get_last_error() == 87:
                    continue  # The listed process already ceased to exist.
                self._ok(handle, "OpenQueryMember")
                handles.append(handle)
                self.observer._member(handle, pid)
            self._ok(self.k.TerminateJobObject(self.job, resources.RESOURCE_STOP_EXIT), "TerminateQueryJob")
            rc = observed_rc if observed_rc is not None else self.wait_head(10000)
            if rc is None:
                raise OSError("QUERY_ORIGINAL_WAIT_UNKNOWN")
            deadline = time.monotonic() + 10
            for handle in handles:
                remaining = max(0, int((deadline - time.monotonic()) * 1000))
                if self.win.WaitForSingleObject(handle, remaining) != 0:
                    raise OSError("QUERY_TERMINATED_MEMBER_WAIT_UNKNOWN")
            if not all(x["returned"] for x in self.close_heads()):
                raise OSError("QUERY_NATIVE_HANDLE_CLOSE_UNKNOWN")
            if not self.drained(budget, 10):
                raise OSError("QUERY_JOB_MEMBERSHIP_UNKNOWN")
            if native.decode_query(self.query())["accounting"]["TotalProcesses"] != total:
                raise OSError("QUERY_MEMBER_BORN_DURING_STOP")
            return rc
        finally:
            for handle in handles:
                self.win.CloseHandle(handle)


def _read(stream, limit):
    stream.seek(0)
    return stream.read(limit).decode("utf-8", "replace").replace("\r\n", "\n")


def _host(observer, root):
    sample = observer.host(root)
    sample["disk_free_bytes"] = min(sample["disk_free_bytes"], shutil.disk_usage(tempfile.gettempdir()).free)
    return sample


def _run_validated(cmd, *, cwd, input, timeout):
    """Private transport. Callers validate the finite query and own the physical mutex."""
    root = Path(cwd)
    job = None
    try:
        budget = resources.load_budget(root)
        if budget is None:
            raise ValueError("QUERY_RESOURCE_POLICY_REQUIRED")
        job = _QueryJob()
        preflight = resources.budget_reason(budget, _host(job.observer, root))
        if preflight:
            raise ValueError(preflight)
        with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as out, \
             tempfile.TemporaryFile() as err:
            src.write(input.encode("utf-8"))
            src.seek(0)
            streams = (src, out, err)
            try:
                flags = job.prepare_query(streams, budget)
                job.launch_query(cmd, root, flags)
            finally:
                for stream in streams:
                    os.set_inheritable(stream.fileno(), False)
            start = time.monotonic()
            limit = budget["MAX_OUTPUT_BYTES"]
            reason = ""
            rc = None
            try:
                while True:
                    elapsed = time.monotonic() - start
                    ms = max(0, min(budget["SAMPLE_INTERVAL_MS"], int(1000 * (timeout - elapsed))))
                    rc = job.wait_head(ms)
                    output = sum(os.fstat(s.fileno()).st_size for s in (out, err))
                    elapsed = time.monotonic() - start
                    reason = resources.budget_reason(budget, _host(job.observer, root), elapsed, output)
                    if rc is not None:
                        # A signaled head can remain in Job accounting until its last
                        # process handle is closed and the kernel publishes membership.
                        if not all(x["returned"] for x in job.close_heads()):
                            raise OSError("QUERY_NATIVE_HANDLE_CLOSE_UNKNOWN")
                        if not job.drained(budget, .2):
                            reason = reason or "DESCENDANTS_AFTER_HEAD_EXIT"
                        break
                    if reason or elapsed >= timeout:
                        reason = reason or "QUERY_TIMEOUT"
                        break
            except Exception as exc:
                reason = "QUERY_OBSERVATION_FAILURE:" + str(exc)
            if reason:
                rc = job.stop_and_wait(budget, rc)
                stdout, stderr = _read(out, limit), _read(err, limit)
                if reason == "QUERY_TIMEOUT":
                    raise QueryTimeout(cmd, timeout, rc, stdout, stderr)
                raise QueryStopped(reason, rc, stdout, stderr)
            return subprocess.CompletedProcess(cmd, rc, _read(out, limit), _read(err, limit))
    except (QueryTimeout, QueryStopped):
        raise
    except Exception as exc:
        if job is None or (not job.process_handle() and
                           (not job.create_entered or job.create_return == 0)):
            if (job is not None and job.create_return == 0
                    and isinstance(exc, FileNotFoundError)):
                raise MissingExecutable(str(exc)) from exc
            raise NotStarted(str(exc)) from exc
        raise  # Unknown native state. The callers retain their physical mutex.
    finally:
        if job is not None:
            job.close_heads()
            # KILL_ON_JOB_CLOSE is an extra backstop, never evidence of emptiness.
            if job.attributes_initialized:
                job.k.DeleteProcThreadAttributeList(job.attributes)
            if job.job:
                job.win.CloseHandle(job.job)
