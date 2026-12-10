"""Real bounded foreground Win32 fixtures for the prospective owned Job slice."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def fixture_child(mode, home):
    home = Path(home)
    home.joinpath("user-code-started").write_text(str(os.getpid()), encoding="ascii")
    if mode in ("normal", "fast"):
        print("fixture-native-ok", flush=True)
        return 0
    if mode == "memory":
        payload = bytearray(40 << 20)  # Tiny isolated test, below 96 MiB hard cap.
        for offset in range(0, len(payload), 4096):
            payload[offset] = 1
        home.joinpath("allocation-ready").write_text(str(len(payload)), encoding="ascii")
        time.sleep(0.8)
        return 0
    if mode == "writer":
        path = home / "owned-writer.txt"
        deadline = time.monotonic() + 2.5  # Every fixture independently terminates quickly.
        with path.open("ab", buffering=0) as stream:
            while time.monotonic() < deadline:
                stream.write(b"owned\n")
                time.sleep(0.015)
        return 0
    if mode == "supervisor":
        command = [str(Path(sys.executable).resolve()), "-B", "-X", "utf8",
                   str(Path(__file__).resolve()), "--child", "writer", str(home)]
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
        home.joinpath("supervisor-child.json").write_text(
            json.dumps({"supervisor_pid": os.getpid(), "child_pid": child.pid}),
            encoding="ascii")
        deadline = time.monotonic() + 1
        while not home.joinpath("owned-writer.txt").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        os._exit(91)  # Real head loss while its own bounded descendant is alive.
    raise ValueError("unknown fixture")


# Child workload deliberately avoids importing controller/SQLite/native test code.
if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--child":
    raise SystemExit(fixture_child(sys.argv[2], sys.argv[3]))

import importlib.util
import hashlib
import uuid

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / ".coord/state.sqlite").is_file()
            and (p / "config/coordinator.toml").is_file())


def run_suite(credentials, output, controller_path, selected=None):
    spec = importlib.util.spec_from_file_location("owned_job_controller_under_test", controller_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    authority = module.Authority(credentials)
    grant = authority.snapshot()
    output = authority.assert_path(output, grant)
    output.mkdir(parents=True, exist_ok=False)
    sources = [controller_path, Path(__file__).resolve(),
               ROOT / "tools/coordinator/arch2_job_members.py",
               ROOT / "tools/coordinator/build_resources.py",
               ROOT / "config/coordinator.toml",
               ROOT / "tools/coordinator/build_resource_native.py"]
    refs = [module.file_ref(p) for p in sources]
    cases = []
    names = selected or ["normal", "no_ack", "wrong_pid", "wrong_creation",
                          "wrong_authority", "resource_stop", "exit_race",
                          "supervisor_loss", "control_close", "remaining_writer",
                          "name_collision", "reopen_identity", "ack_input_changed",
                          "terminal_write_retry", "close_after_head_closed"]

    def record(path, value):
        with path.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=True, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())

    for name in names:
        mode = {"normal": "normal", "resource_stop": "memory", "exit_race": "fast",
                "supervisor_loss": "supervisor", "close_after_head_closed": "supervisor",
                "terminal_write_retry": "normal"}.get(name, "writer")
        folder = output / name
        command = [str(Path(sys.executable).resolve()), "-B", "-X", "utf8",
                   str(Path(__file__).resolve()), "--child", mode, str(folder)]
        case_refs = list(refs)
        extra_input = None
        if name == "ack_input_changed":
            extra_input = output / "fixture-exclusive-input.txt"
            extra_input.write_text("before ACK", encoding="ascii")
            case_refs.append(module.file_ref(extra_input))
        controller = module.Controller(authority, folder, command, case_refs)
        pipe = None
        result = {"case": name, "passed": False}
        try:
            identity = controller.launch()
            assert not (folder / "user-code-started").exists(), "suspended child executed"
            assert controller.native.state()["member_pids"] == [identity["pid"]]
            if name in ("no_ack", "wrong_pid", "wrong_creation", "wrong_authority", "ack_input_changed"):
                altered = dict(identity)
                altered_authority = dict(controller.grant)
                try:
                    if name == "no_ack":
                        controller.resume()
                    elif name == "ack_input_changed":
                        controller.acknowledge(identity, controller.grant)
                        extra_input.write_text("after ACK changed fixture input", encoding="ascii")
                        controller.resume()
                    else:
                        if name == "wrong_pid":
                            altered["pid"] += 1
                        elif name == "wrong_creation":
                            altered["creation_filetime_100ns"] += 1
                        else:
                            altered_authority["fencing_generation"] += 1
                        controller.acknowledge(altered, altered_authority)
                except module.Refused as exc:
                    controller.event("expected-refusal", reason=str(exc),
                                     caller_case=name, go_occurred=controller.go)
                    result["refused_reason"] = str(exc)
                else:
                    raise AssertionError("negative input accepted")
                assert not controller.go and not (folder / "user-code-started").exists()
                terminal = controller.abort_before_go("EXPECTED_NEGATIVE_FIXTURE:" + name)
                assert terminal["go_occurred"] is False
            else:
                if name == "name_collision":
                    other = module.NamedJob()
                    try:
                        other.prepare_named(controller.streams, controller.budget, controller.name)
                    except module.Refused as exc:
                        assert str(exc) == "JOB_NAME_ALREADY_EXISTS"
                        controller.event("expected-name-collision", reason=str(exc),
                                         original_members=controller.native.state())
                        result["refused_reason"] = str(exc)
                    else:
                        raise AssertionError("existing name accepted")
                    finally:
                        if other.job:
                            other.win.CloseHandle(other.job)
                if name == "reopen_identity":
                    reopened = controller.native.reopen(controller.name)
                    controller.event("reopen-same-object", compare_object_handles=True,
                                     reopened_handle=reopened, retained_original=True)
                    controller.native.win.CloseHandle(reopened)
                    missing_name = controller.name + ".missing"
                    missing = controller.native.k.OpenJobObjectW(module.JOB_ACCESS, False, missing_name)
                    assert not missing and controller.native.c.get_last_error() == 2
                    controller.event("reopen-missing-refused", error=2, no_create_call=True)
                    # Compare with a distinct, empty owned Job; never another project's object.
                    other = module.NamedJob()
                    try:
                        other.prepare_named(controller.streams, controller.budget,
                                            "Local\\FPG." + uuid.uuid4().hex)
                        same = controller.native.base.CompareObjectHandles(controller.native.job, other.job)
                        assert not same
                        controller.event("different-job-refused", compare_object_handles=False)
                    finally:
                        if other.attributes_initialized:
                            other.k.DeleteProcThreadAttributeList(other.attributes)
                        if other.job:
                            other.win.CloseHandle(other.job)
                controller.acknowledge(identity, controller.grant)
                controller.resume()
                if name == "close_after_head_closed":
                    assert controller.observe_wait(1500) == 91
                    controller.close_heads()
                    assert not controller.native.process_handle()
                    assert not controller.native.state()["empty"]
                    controller.event("head-closed-descendants-live",
                                     state=controller.native.state())
                    controller.close()
                    terminal = controller.terminal
                    assert terminal["actual_child_exit_code"] == 91
                    assert "OWNER_CONTEXT_CLEANUP" in terminal["errors"]
                    assert controller.close_ref is not None
                elif name == "terminal_write_retry":
                    original_add = controller.journal.add
                    def fail_terminal(kind, payload):
                        if kind == "terminal":
                            raise OSError("INJECTED_TERMINAL_PERSISTENCE_FAILURE")
                        return original_add(kind, payload)
                    controller.journal.add = fail_terminal
                    try:
                        controller.finish()
                    except OSError as exc:
                        assert str(exc) == "INJECTED_TERMINAL_PERSISTENCE_FAILURE"
                        persistence_error = type(exc).__name__ + ":" + str(exc)
                        assert controller.terminal is None and controller.terminal_ref is None
                        assert controller.wait_ref is not None and controller.actual_rc == 0
                        assert not list(folder.glob("*-terminal.json"))
                        assert controller.native.state()["empty"]
                    else:
                        raise AssertionError("terminal persistence failure was swallowed")
                    finally:
                        controller.journal.add = original_add
                    controller.event("terminal-persistence-failure-observed",
                        error=persistence_error, native_job_empty=True, cached_terminal=False,
                        original_wait=controller.wait_ref, original_rc=controller.actual_rc,
                        injection_scope="FIXTURE_JOURNAL_TERMINAL_WRITE_POINT_ONLY")
                    original_wait = controller.wait_ref
                    terminal = controller._terminal(controller.native.state())
                    assert controller.terminal_durable() and controller.wait_ref == original_wait
                    result["terminal_retry_without_reexecution"] = True
                elif name == "exit_race":
                    assert controller.observe_wait(1500) == 0
                    state = controller.stop("FIXTURE_STOP_AFTER_NATURAL_EXIT")
                    terminal = controller._terminal(state)
                    assert terminal["actual_child_exit_code"] == 0
                    assert terminal["errors"] == ["FIXTURE_STOP_AFTER_NATURAL_EXIT"]
                elif name in ("control_close", "remaining_writer", "name_collision", "reopen_identity"):
                    deadline = time.monotonic() + 1
                    while not (folder / "user-code-started").exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    assert (folder / "user-code-started").exists()
                    if name == "remaining_writer":
                        try:
                            controller.certify_empty()
                        except module.Refused as exc:
                            assert str(exc) == "OWN_JOB_WRITERS_REMAIN"
                            controller.event("expected-writer-refusal", reason=str(exc))
                            result["refused_reason"] = str(exc)
                        else:
                            raise AssertionError("live writer incorrectly certified empty")
                    pipe = os.pipe()
                    os.close(pipe[1])  # Actual control connection closure, not an injected boolean.
                    pipe = (pipe[0], None)
                    terminal = controller.finish(control_read_fd=pipe[0])
                    assert "CONTROL_CHANNEL_CLOSED" in terminal["errors"]
                else:
                    terminal = controller.finish(soft_limit=(24 << 20) if name == "resource_stop" else None)
                if name == "normal":
                    assert terminal["outcome"] == "SUCCEEDED_OWN_FIXTURE"
                    assert terminal["actual_child_exit_code"] == 0
                    assert (folder / "user-code-started").exists()
                elif name == "resource_stop":
                    assert "FIXTURE_JOB_PRIVATE_SOFT_LIMIT" in terminal["errors"]
                    assert terminal["peak_job_private_bytes"] >= 24 << 20
                elif name == "supervisor_loss":
                    assert terminal["actual_child_exit_code"] == 91
                    assert "DESCENDANTS_AFTER_HEAD_EXIT" in terminal["errors"]
                    assert (folder / "supervisor-child.json").exists()
            assert terminal["job_empty_observation"]["empty"]
            assert terminal["job_empty_observation"]["member_pids"] == []
            assert terminal["job_empty_observation"]["accounting"]["ActiveProcesses"] == 0
            assert terminal["production_release_permitted"] is False
            assert terminal["mathematical_pass"] is False
            assert terminal["minimum_physical_bytes"] >= 3 << 30
            assert terminal["minimum_commit_headroom_bytes"] >= 4 << 30
            assert terminal["minimum_disk_free_bytes"] >= 2 << 30
            writer = folder / "owned-writer.txt"
            if writer.exists():
                size = writer.stat().st_size
                time.sleep(0.05)
                assert writer.stat().st_size == size, "writer remained active after terminal"
                result["writer_size_stable_after_terminal"] = True
            # The same terminal object cannot create a second settlement record.
            prior = controller.journal.sequence
            assert controller._terminal(terminal["job_empty_observation"]) == terminal
            assert controller.journal.sequence == prior
            result.update(passed=True, terminal=terminal, native_identity=identity,
                          evidence_directory=folder.relative_to(ROOT).as_posix())
        except BaseException as exc:
            result["error"] = type(exc).__name__ + ":" + str(exc)
        finally:
            if pipe and pipe[0] is not None:
                os.close(pipe[0])
            try:
                controller.close()
            except BaseException as exc:
                result.update(passed=False, cleanup_error=type(exc).__name__ + ":" + str(exc))
            result["evidence"] = list(controller.journal.refs)
            record(folder / "fixture-result.json", result)
        cases.append(result)
        print(json.dumps({"case": name, "passed": result["passed"],
                          "error": result.get("error"),
                          "cleanup_error": result.get("cleanup_error")}), flush=True)
        if not result["passed"]:
            break  # A concrete failure is repaired before widening the suite.
    summary = {"schema": "OWNED_JOB_REAL_WINDOWS_FIXTURES_V1", "at_utc": module.utc(),
        "all_passed": len(cases) == len(names) and all(x["passed"] for x in cases),
        "requested_cases": names, "cases": cases, "tested_sources": refs,
        "authority": grant, "production_resources_touched": False,
        "original_historical_evidence_modified": False,
        "E1_E8_complete": False, "production_integrated": False,
        "boundaries": module.BOUNDARIES}
    record(output / "summary.json", summary)
    return 0 if summary["all_passed"] else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--credentials", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--controller", type=Path,
                        default=Path(__file__).with_name("owned_job_controller.py"))
    parser.add_argument("--case", action="append", dest="cases")
    args = parser.parse_args()
    return run_suite(args.credentials.resolve(), args.output.resolve(),
                     args.controller.resolve(), args.cases)


if __name__ == "__main__":
    raise SystemExit(main())
