"""Reuse authenticated, kernel-held file bytes within one L4 verifier invocation."""
from __future__ import annotations
from verified_read_window_context import _ACTIVE, current, _is_artifact

from contextlib import ExitStack, contextmanager
import hashlib
import json
import marshal
import os
from pathlib import Path
import threading
import planning_input_paths as planning_paths
import time

from basis_inventory import BasisError
from scoped_paid_windows_change_bindings_r12 import WindowsFile, full_hash


# Bound native descriptors and retained, serialized graph data independently.
_MAX_TRANSACTION_FILES = 8192
_MAX_TRANSACTION_DIRS = 2048
_MAX_FILES = 1024
_MAX_ARCHIVES = 8
_MAX_BINARIES = 32
_MIN_ARTIFACT_BYTES = 64 << 10
_MAX_GRAPH_BYTES = 64 << 20
_MAX_PORTFOLIO_BYTES = 64 << 20


import ancestor_kernel as _static_ancestor_kernel
import basis_inventory as _static_basis_inventory
import bounded_paid_input_batch_r122 as _static_bounded_paid_input_batch_r122
import fresh_artifact as _static_fresh_artifact
import scoped_paid_windows_change_bindings_r12 as _static_scoped_paid_windows_change_bindings_r12


import archived_review_authority as _static_archived_review_authority
import scoped_leaf_producer_r12 as _static_scoped_leaf_producer_r12


def _file_state(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)




class _TransactionArtifacts:
    """Canonical file digests held from their first content read until the L4 writer checks them."""

    def __init__(self, window, paid):
        process_created = _static_bounded_paid_input_batch_r122.process_created
        self.window = window
        self.paid = paid
        self.binding = window.transaction_binding
        self.transaction = paid.transaction
        self.created = process_created()
        self.owned = {}
        self.borrowed = {}
        self.receipts = {}
        self.receipt_build = None
        self.journal = None
        self.journal_unavailable = False
        self.borrow_guard = None
        self.borrow_window = None
        self.borrow_epoch = None
        self.last_check = 0.0
        self.failed = False

    def exact_owner(self):
        _paid_l4_context = _static_scoped_leaf_producer_r12._paid_l4_context
        w = self.window
        p = self.paid
        return (current(w.root) is w and p is _paid_l4_context.get() and not p.closed and (not self.borrowed or p.poisoned is None)
                and w.transaction_binding == self.binding and p.transaction == self.transaction
                and p.root == w.root and p.resource_check is w.check_budget and p.check_slot())

    def check(self, *, final=False):
        try:
            self._check(final=final)
        except BaseException:
            self.failed = True
            raise

    def _check(self, *, final):
        process_created = _static_bounded_paid_input_batch_r122.process_created
        if self.failed:
            raise BasisError("L4_REPLAY_ARTIFACT_PREVIOUS_FAILURE")
        if not self.exact_owner():
            raise BasisError("L4_REPLAY_ARTIFACT_OWNER_CHANGED")
        now = time.monotonic()
        if not final and now - self.last_check < 0.25:
            return
        self.window.check_budget()
        if process_created() != self.created:
            raise BasisError("L4_REPLAY_ARTIFACT_PROCESS_CHANGED")
        if self.journal is not None:
            # Each attempt starts at the last proved cursor. A changing volume may
            # advance the end during a query. No retry skips the intervening records.
            if not any(self.journal.prove() for _ in range(3)):
                raise BasisError("L4_REPLAY_ARTIFACT_JOURNAL_GAP")
        if self.borrow_guard is not None:
            p = self.paid
            maps = p.maps
            if (p.owner != os.getpid() or p.created != self.created or maps is None or maps.fallback is not None
                    or maps.guard is not self.borrow_guard or self.borrow_guard.closed
                    or self.borrow_guard.window is not self.borrow_window or self.borrow_window.epoch != self.borrow_epoch):
                raise BasisError("L4_REPLAY_PAID_GUARD_CHANGED")
            maps.check()
        self.last_check = now
        self.window.stats["transaction_artifact_checks"] += 1

    def _borrow(self, path, before):
        READER = _static_bounded_paid_input_batch_r122.READER
        logical_path = _static_scoped_paid_windows_change_bindings_r12.logical_path
        p = self.paid
        maps = p.maps
        if (p.poisoned or not p.issued or maps is None or len(p.rows) != p.issued or READER.get() is not None
                or p.owner != os.getpid() or p.created != self.created or maps.fallback is not None):
            return None
        g = maps.guard
        if (g is None or g.closed or g.window is None or g.pid != os.getpid()
                or len(g.handles) != p.rows[-1]["counts"]["retained_inputs"]):
            return None
        item = g.handles.get(str(path))
        if item is None:
            return None
        if self.borrow_guard is None:
            # The first borrowed digest can only come from an already-issued
            # signed map. Validate the namespace before publishing that digest.
            maps.check()
            self.borrow_guard, self.borrow_window, self.borrow_epoch = g, g.window, g.window.epoch
        if g is not self.borrow_guard or g.window is not self.borrow_window or g.window.epoch != self.borrow_epoch:
            raise BasisError("L4_REPLAY_PAID_GUARD_CHANGED")
        h,ref = item
        ident = g.window.ident(h)
        if (ident[0] != g.window.volume or ident[1] not in g.window.file_ids or not before.st_ino or int.from_bytes(ident[1],"little") != before.st_ino
                or ref["path"] != logical_path(self.window.root,path) or ref["bytes"] != before.st_size):
            raise BasisError("L4_REPLAY_PAID_BINDING_CHANGED")
        g.api.verify_path(h,path)
        state = _file_state(before)
        if _file_state(path.stat()) != state:
            raise BasisError("L4_REPLAY_PAID_PATH_CHANGED")
        record = (h, ident, state, ref["sha256"])
        if self.borrowed.setdefault(path,record) != record:
            raise BasisError("L4_REPLAY_PAID_FILE_CHANGED")
        self.window.stats["replay_paid_hits"] += 1
        self.window.stats["replay_paid_bytes"] += before.st_size
        return ref["sha256"]

    def parent_artifact(self, path, reference):
        # The caller supplies only a row from this capture's exact module map.
        # Refuse an alias of a differently spelled path before looking up a handle.
        if str(path) != str(self.window.root / reference["path"]) or not _is_artifact(self.window.root,path):
            return None
        borrowed = self.borrowed.get(path)
        owned = self.owned.get(path)
        if borrowed is None and owned is None:
            return None
        try:
            self.check()
            if borrowed is not None:
                h, ident, state, digest = borrowed
                g = self.borrow_guard
                item = g.handles.get(str(path))
                if (not item or item[0] != h or item[1] != reference or self.borrow_window.ident(h) != ident
                        or ident[1] not in self.borrow_window.file_ids or _file_state(path.stat()) != state):
                    raise BasisError("L4_HELD_PARENT_BORROW_CHANGED")
                g.api.verify_path(h,path)
            else:
                h, _, state, digest = owned
                self.window._verify(path,owned)
                volume, file_id = self.journal.ident(h)
                if volume != self.journal.volume or file_id not in self.journal.file_ids:
                    raise BasisError("L4_HELD_PARENT_OWNED_CHANGED")
            if state[2] != reference["bytes"] or digest != reference["sha256"]:
                raise BasisError("L4_HELD_PARENT_CAPTURE_CHANGED")
            self.window.stats["held_parent_artifact_hits"] += 1
            return dict(reference)
        except BaseException:
            self.failed = True
            raise

    def _init_journal(self):
        from types import SimpleNamespace
        JournalWindow = _static_scoped_paid_windows_change_bindings_r12.JournalWindow
        w = self.window
        anchor = w.root/"lean-toolchain"
        with w.api.guarded(anchor) as (_, stream):
            raw = stream.read(4097)
        if not raw or len(raw) > 4096:
            raise BasisError("L4_REPLAY_TOOLCHAIN_ANCHOR")
        ref = dict(path="lean-toolchain",bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        journal = JournalWindow(SimpleNamespace(root=w.root,api=w.api,reference=ref))
        try:
            journal.directory(w.root, anchor=True)
        except BaseException:
            journal.close()
            raise
        w.stack.callback(self._release_journal, journal)
        self.journal = journal

    @staticmethod
    def _release_journal(journal):
        # The writer already checked the entire interval. Release the anchor
        # with the same cancellation used for other read handles in release().
        stream, journal.stream_guard = journal.stream_guard, None
        try:
            journal.close()
        finally:
            if stream is not None:
                stream.__exit__(GeneratorExit, GeneratorExit(), None)

    def digest(self, path, before, *, receipt=False):
        records = self.receipts if receipt else self.owned
        prefix = "recovery_receipt" if receipt else "replay_first_read"
        w = self.window
        try:
            self.check()
            entry = records.get(path)
            if entry is not None:
                if _file_state(before) != entry[2]:
                    raise BasisError("L4_REPLAY_OWNED_IDENTITY_CHANGED")
                w._verify(path,entry)
                w.stats[prefix + "_hits"] += 1
                w.stats[prefix + "_reused_bytes"] += before.st_size
                return entry[3]
            if not receipt and len(self.owned) + len(self.borrowed) >= _MAX_TRANSACTION_FILES and path not in self.borrowed:
                w.stats["replay_capacity_fallbacks"] += 1
                return None
            shared = None if receipt else self._borrow(path, before)
            if shared is not None:
                return shared
            if path in self.borrowed:
                raise BasisError("L4_REPLAY_PAID_BINDING_LOST")
            if self.journal is None:
                anchor = w.root / "lean-toolchain"
                if self.journal_unavailable or not anchor.is_file() or path.drive.casefold() != anchor.drive.casefold():
                    return None
                try:
                    self._init_journal()
                except (OSError, ValueError, RuntimeError):
                    if self.borrowed or self.paid.issued or self.owned or self.receipts:
                        raise
                    # No new authority was published. The normal legacy reader
                    # still authenticates this and all later unguarded inputs.
                    self.journal_unavailable = True
                    w.stats["replay_journal_unavailable"] += 1
                    return None
            if path.drive.casefold() != self.journal.path.drive.casefold():
                return None
            journal = self.journal
            if len(journal.dirs)+len(path.parents) > _MAX_TRANSACTION_DIRS and path.parent not in journal.dirs:
                w.stats["replay_capacity_fallbacks"] += 1
                return None
            # Keep a second, unread FILE_OBJECT on the exact same guarded NTFS
            # name. Releasing the content file object allows Windows to trim it.
            with w.api.guarded(path) as (data_handle, stream):
                original = journal.ident(data_handle)
                identity = _file_state(before)
                if (not before.st_ino or int.from_bytes(original[1],"little") != before.st_ino
                        or _file_state(os.fstat(stream.fileno())) != identity or original[0] != journal.volume):
                    raise BasisError("L4_REPLAY_ARTIFACT_OPEN_RACE")
                journal.file(path,data_handle)
                digest = w._stream_hash(stream,before.st_size)
                unread, descriptor = w.stack.enter_context(w.api.guarded(path))
                if journal.ident(unread) != original:
                    raise BasisError("L4_REPLAY_ARTIFACT_TRANSFER_CHANGED")
                entry = unread,descriptor,identity,digest
                w._verify(path,entry)
                records[path] = entry
            if receipt:
                w.stats["recovery_receipt_first_reads"] += 1
                w.stats["recovery_receipt_first_bytes"] += before.st_size
            else:
                w.stats["replay_first_reads"] += 1
                w.stats["replay_first_read_bytes"] += before.st_size
            w.stats["replay_unread_guard_opens"] += 1
            return digest
        except BaseException:
            self.failed = True
            raise

    def verify(self):
        try:
            self._verify_all()
        except BaseException:
            self.failed = True
            raise

    def _verify_all(self):
        self.check(final=True)
        for held in (self.owned, self.receipts):
            for path, entry in held.items():
                self.window.poll_budget()
                self.window._verify(path, entry)
                volume, file_id = self.journal.ident(entry[0])
                if volume != self.journal.volume or file_id not in self.journal.file_ids:
                    raise BasisError("L4_REPLAY_OWNED_FINAL_JOURNAL_ID")
        if self.borrowed:
            g = self.borrow_guard
            for path,(h,ident,state,digest) in self.borrowed.items():
                self.window.poll_budget()
                item = g.handles.get(str(path))
                if (item is None or item[0] != h or item[1]["sha256"] != digest or g.window.ident(h) != ident
                        or ident[1] not in g.window.file_ids or _file_state(path.stat()) != state):
                    raise BasisError("L4_REPLAY_PAID_FINAL_IDENTITY")
                g.api.verify_path(h,path)
        self.check(final=True)


class ReadWindow:
    def __init__(self, root):
        self.root = root
        self.owner = os.getpid(), threading.get_ident()
        self.api = WindowsFile() if os.name == "nt" else None
        self.stack = ExitStack()
        self.files = {}
        self.graphs = {}
        self.portfolio_sha = None
        self.portfolio_stack = None
        self.portfolio_file = None
        self.portfolio_ids = set()
        self.contracts = {}
        self.contract_bytes = 0
        self.graph_bytes = 0
        self.closed = False
        self.transaction_assets = None
        self.transaction_binding = None
        self.check_budget = None
        self.last_budget_check = 0.0
        self.archive_captures = {}
        self.last_parent_capture = None
        self.capture_bytes = 0
        self.stats = dict(held_parent_artifact_hits=0, replay_journal_unavailable=0, recovery_receipt_first_reads=0, recovery_receipt_first_bytes=0,
                          recovery_receipt_hits=0, recovery_receipt_reused_bytes=0, transaction_artifact_checks=0, replay_paid_hits=0, replay_paid_bytes=0,
                          replay_capacity_fallbacks=0, replay_first_reads=0, replay_first_read_bytes=0,
                          replay_first_read_hits=0, replay_first_read_reused_bytes=0, replay_unread_guard_opens=0, pinned_files=0, hashed_bytes=0, reused_file_reads=0,
                          reused_bytes=0, decoded_graphs=0, reused_graphs=0, portfolio_parses=0, portfolio_hits=0,
                          portfolio_content_reads=0, portfolio_content_hits=0)

    def poll_budget(self):
        if self.check_budget is None:
            return
        now = time.monotonic()
        if now - self.last_budget_check >= 0.25:
            self.last_budget_check = now
            self.check_budget()
            if self.transaction_assets is not None:
                self.transaction_assets.check()

    def _stream_hash(self, stream, size):
        if self.check_budget is None:
            return full_hash(stream, size)
        stream.seek(0)
        digest = hashlib.sha256()
        actual = 0
        for block in iter(lambda: stream.read(1 << 20), b""):
            self.poll_budget()
            actual += len(block)
            digest.update(block)
        if actual != size:
            raise BasisError("L4_HELD_INPUT_SIZE_CHANGED")
        return digest.hexdigest()

    def _verify(self, path, entry):
        handle, stream, identity, _ = entry
        self.api.verify_path(handle, path)
        if (_file_state(os.fstat(stream.fileno())) != identity
                or _file_state(path.stat()) != identity):
            raise BasisError("L4_HELD_INPUT_IDENTITY_CHANGED:" + str(path))

    def digest(self, path, before, *, signed_archive=False):
        """The caller has already checked a canonical, reparse-free path."""
        self.poll_budget()
        if self.api is None:
            return None
        if self.transaction_assets is not None and not signed_archive and _is_artifact(self.root,path):
            result = self.transaction_assets.digest(path,before)
            if result is not None:
                return result
        if not signed_archive and (before.st_size < _MIN_ARTIFACT_BYTES or not _is_artifact(self.root, path)):
            return None
        existing = self.files.get(path)
        if existing is not None:
            self._verify(path, existing)
            self.stats["reused_file_reads"] += 1
            self.stats["reused_bytes"] += before.st_size
            return existing[3]
        # Recursive parent inputs commonly fill the artifact budget before the
        # signed stdout reader runs. Keep a small independent reserve for it.
        limit = _MAX_FILES
        if signed_archive or path.suffix.lower() in (".dll", ".exe"):
            limit += _MAX_BINARIES
        if signed_archive:
            limit += _MAX_ARCHIVES
        if len(self.files) >= limit:
            return None
        # The OS rejects an outstanding writer or writable mapping, including
        # through a hard link. Pin and hash the same object before publishing it.
        handle, stream = self.stack.enter_context(self.api.guarded(path))
        self.api.status(handle)  # confirms fixed local NTFS and native FILE_ID
        identity = _file_state(before)
        if not before.st_ino or _file_state(os.fstat(stream.fileno())) != identity:
            raise BasisError("L4_HELD_INPUT_OPEN_RACE:" + str(path))
        digest = self._stream_hash(stream, before.st_size)
        entry = handle, stream, identity, digest
        self._verify(path, entry)
        self.files[path] = entry
        self.stats["pinned_files"] += 1
        self.stats["hashed_bytes"] += before.st_size
        return digest

    def recovery_receipt_digest(self, path, before, reference):
        """Hold one original recovery report and its phase-2 report for this writer."""
        _plain_path = _static_fresh_artifact._plain_path
        tx = self.transaction_assets
        if tx is None:
            return None
        path = Path(path)
        if not path.is_relative_to(self.root):
            return None
        relative = path.relative_to(self.root)
        parts = relative.parts
        if (len(parts) != 4 or parts[:2] != ("work", "r7fr")
                or len(parts[2]) != 16 or any(c not in "0123456789abcdef" for c in parts[2])
                or parts[3] not in ("result.json", "p2.result.json")
                or tx.receipt_build not in (None, parts[2]) or before.st_size > 32 << 20):
            return None
        if (type(reference) is not dict or reference.get("path") != relative.as_posix()
                or type(reference.get("bytes")) is not int or reference["bytes"] != before.st_size
                or type(reference.get("sha256")) is not str or len(reference["sha256"]) != 64):
            tx.failed = True
            raise BasisError("L4_RECOVERY_RECEIPT_REFERENCE")
        _plain_path(path)
        if path.resolve() != path:
            tx.failed = True
            raise BasisError("L4_RECOVERY_RECEIPT_PATH")
        digest = tx.digest(path, before, receipt=True)
        if digest is None:
            return None
        if digest != reference["sha256"]:
            tx.failed = True
            raise BasisError("L4_RECOVERY_RECEIPT_CONTENT_CHANGED")
        tx.receipt_build = parts[2]
        return digest

    def decoded_archive(self, asset, binding, reader, *, typed):
        """Only the audited pure archive readers enter this method from signed_archives."""
        if self.api is None:
            return reader(self.root, asset, binding) if typed else reader(self.root, binding)
        ref = binding["original_kernel_stdout"]
        path = self.root / ref["path"]
        _plain_path = _static_fresh_artifact._plain_path
        _plain_path(path)
        if (path.parent != self.root / ".coord/build_exit" or path.name != binding["build_id"] + ".stdout"
                or path.resolve() != path):
            raise BasisError("L4_ARCHIVE_PATH_BINDING")
        before = path.stat()
        # Match the reviewed decoders' admission limit before any full-file hash.
        if before.st_size > ((64 if typed else 32) << 20):
            raise BasisError("L4_ARCHIVE_SIZE:" + str(path))
        actual = self.digest(path, before, signed_archive=True)
        if actual is not None and actual != ref["sha256"]:
            raise BasisError("L4_ARCHIVE_BYTES_CHANGED:" + str(path))
        key = (reader, typed, asset, path, actual)
        if actual is not None and key in self.graphs:
            self.stats["reused_graphs"] += 1
            # These bytes are produced solely by marshal.dumps below; never accept
            # marshal data from files, callers, transactions, or previous processes.
            return marshal.loads(self.graphs[key])
        self.poll_budget()
        graph = reader(self.root, asset, binding) if typed else reader(self.root, binding)
        self.poll_budget()
        self.stats["decoded_graphs"] += 1
        if actual is not None and self.graph_bytes < _MAX_GRAPH_BYTES:
            data = marshal.dumps(graph, 4)
            if len(data) <= _MAX_GRAPH_BYTES - self.graph_bytes:
                self.graphs[key] = data
                self.graph_bytes += len(data)
        return graph

    @contextmanager
    def proposal_portfolio(self):
        """Pin the one read-only portfolio over this proposal, then release before any operation writes."""
        if self.transaction_assets is None or self.portfolio_stack is not None:
            yield
            return
        with ExitStack() as stack:
            self.portfolio_stack = stack
            try:
                yield
                if self.portfolio_file is not None:
                    self._verify_portfolio()
            finally:
                self.portfolio_file = None
                self.portfolio_stack = None
                self.portfolio_ids.clear()

    def request_portfolio_ids(self, ordered):
        # Only IDs guide which rows to retain. Values always come from independent decoding of held bytes.
        if self.portfolio_stack is not None and len(ordered) <= 256:
            self.portfolio_ids = set(ordered)

    def _verify_portfolio(self):
        _plain_path = _static_fresh_artifact._plain_path
        path, entry, _ = self.portfolio_file
        _plain_path(path)
        if path.resolve() != path or not self.transaction_assets.exact_owner():
            raise BasisError("L4_PORTFOLIO_OWNER_OR_PATH_CHANGED")
        self.poll_budget()
        self._verify(path, entry)

    def portfolio_input(self, path):
        if self.portfolio_stack is None:
            return None
        if path != self.root / "docs/registry/base_contracts.json":
            raise BasisError("L4_PORTFOLIO_NONCANONICAL_NAME")
        if self.portfolio_file is None:
            _plain_path = _static_fresh_artifact._plain_path
            _plain_path(path)
            if path.resolve() != path or not self.transaction_assets.exact_owner():
                raise BasisError("L4_PORTFOLIO_OWNER_OR_PATH_CHANGED")
            self.poll_budget()
            before = _file_state(path.stat())
            if before[2] > _MAX_PORTFOLIO_BYTES:
                return None
            handle, stream = self.portfolio_stack.enter_context(self.api.guarded(path))
            self.api.status(handle)
            if not before[1] or _file_state(os.fstat(stream.fileno())) != before:
                raise BasisError("L4_PORTFOLIO_OPEN_RACE")
            raw = stream.read(before[2] + 1)
            if len(raw) != before[2]:
                raise BasisError("L4_PORTFOLIO_SIZE_CHANGED")
            entry = (handle, stream, before, hashlib.sha256(raw).hexdigest())
            self.portfolio_file = (path, entry, raw)
            self.stats["portfolio_content_reads"] += 1
        else:
            self.stats["portfolio_content_hits"] += 1
        self._verify_portfolio()
        _, entry, raw = self.portfolio_file
        return raw, entry[3]

    def contract_rows(self, subject):
        # Each frontier needs its own contract and those of its direct parents.
        inside_file = _static_basis_inventory.inside_file
        path = inside_file(self.root, "docs/registry/base_contracts.json")
        held = self.portfolio_input(path)
        if held is not None:
            raw, digest = held
        else:
            before = _file_state(path.stat())
            raw = path.read_bytes()
            if before != _file_state(path.stat()) or len(raw) != before[2]:
                raise BasisError("L4_PORTFOLIO_CHANGED_DURING_READ")
            digest = hashlib.sha256(raw).hexdigest()
        required = {subject["asset_id"], *subject["dependency_asset_ids"]}
        if digest == self.portfolio_sha and required <= self.contracts.keys():
            self.stats["portfolio_hits"] += 1
            return [json.loads(self.contracts[name]) for name in sorted(required)]
        values = json.loads(raw.decode("utf-8-sig"))["assets"]
        distinct = {value["asset_id"] for value in values}
        if len(distinct) != len(values):
            raise BasisError("REGISTERED_PROSPECTIVE_CONTRACT")
        if digest != self.portfolio_sha:
            self.contracts.clear()
            self.contract_bytes = 0
            self.portfolio_sha = digest
        selected = []
        wanted = required | self.portfolio_ids
        self.stats["portfolio_parses"] += 1
        for value in values:
            if value["asset_id"] not in wanted:
                continue
            if value["asset_id"] in required:
                selected.append(value)
            name = value["asset_id"]
            if name not in self.contracts:
                data = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                if self.contract_bytes + len(data) <= 8 << 20:
                    self.contracts[name] = data
                    self.contract_bytes += len(data)
        return selected

    def keep_archive_capture(self, observation, current):
        if self.transaction_binding is None:
            return
        # Keep only the original source-path selection and expected relevant
        # digest. No parsed declaration or certificate is a commit authority.
        key = current["relevant_sha256"]
        compact = {"closure_sha256": observation["closure_sha256"], "modules": {
            n: {"artifacts": [{"path": p["path"]} for p in row["artifacts"]]}
            for n, row in observation["modules"].items()}}
        raw = json.dumps(compact, sort_keys=True, separators=(",", ":")).encode("utf8")
        # This is the map returned by the original fresh capture after the archived
        # replay reader compared both signed snapshots. Bound its lifetime and size.
        self.last_parent_capture = (current.get("artifacts_by_module")
                                    if self.transaction_assets is not None and len(raw) <= 2 << 20 else None)
        if key in self.archive_captures:
            if self.archive_captures[key] != raw:
                raise BasisError("L4_ARCHIVE_SELECTION_CHANGED")
            return
        if len(self.archive_captures) >= 32 or len(raw) + self.capture_bytes > 16 << 20:
            raise BasisError("L4_TRANSACTION_CAPTURE_LIMIT")
        self.archive_captures[key] = raw
        self.capture_bytes += len(raw)

    @contextmanager
    def held_parent_rows(self, artifacts):
        captured, self.last_parent_capture = self.last_parent_capture, None
        owner = self.transaction_assets
        if captured is None or captured is not artifacts or owner is None or self.closed:
            yield None
            return
        # Prove the complete interval around all short per-file identity checks.
        # The writer retains its independent complete capture and native final pass.
        owner.check(final=True)
        yield owner.parent_artifact
        owner.check(final=True)

    def verify_paths(self):
        _plain_path = _static_fresh_artifact._plain_path
        for path, entry in self.files.items():
            self.poll_budget()
            _plain_path(path)
            if path.resolve() != path:
                raise BasisError("L4_HELD_INPUT_PATH_CHANGED:" + str(path))
            self._verify(path, entry)

    def verify_for_commit(self, binding):
        if self.closed or self.transaction_binding != binding or current(self.root) is not self:
            raise BasisError("L4_TRANSACTION_READ_SCOPE_CHANGED")
        kernel = _static_ancestor_kernel
        archive = _static_archived_review_authority
        for digest, raw in self.archive_captures.items():
            fresh = archive._archive_current_capture(kernel, self.root, json.loads(raw))
            if fresh["relevant_sha256"] != digest:
                raise BasisError("L4_ARCHIVE_CHANGED_BEFORE_COMMIT")
        self.verify_paths()
        if self.transaction_assets is not None:
            self.transaction_assets.verify()

    def release(self):
        self.last_parent_capture = None
        self.closed = True
        try:
            # Exit the held generators by cancellation: they close every read
            # handle without repeating their successful-read pathname checks.
            self.stack.__exit__(GeneratorExit, GeneratorExit(), None)
        finally:
            self.transaction_assets = None
            self.files.clear()
            self.graphs.clear()
            self.contracts.clear()
            self.archive_captures.clear()
            self.portfolio_sha = None
            self.contract_bytes = self.graph_bytes = self.capture_bytes = 0

    def close(self):
        try:
            self.verify_paths()
        finally:
            self.release()


@contextmanager
def transaction_evaluation(root, binding, *, check_budget=None):
    # Nested or competing transactions must never join an outer proposal.
    window = ReadWindow(Path(root).resolve())
    window.transaction_binding = binding
    window.check_budget = check_budget
    token = _ACTIVE.set(window)
    try:
        if (os.name == "nt" and isinstance(binding, str) and len(binding) == 64
                and all(c in "0123456789abcdef" for c in binding) and check_budget is not None):
            _paid_l4_context = _static_scoped_leaf_producer_r12._paid_l4_context
            paid = _paid_l4_context.get()
            if (paid is not None and paid.root == window.root and paid.resource_check is check_budget
                    and not paid.closed and paid.check_slot()):
                window.transaction_assets = _TransactionArtifacts(window,paid)
        yield window
    finally:
        try:
            window.release()
        finally:
            _ACTIVE.reset(token)


@contextmanager
def evaluation(root):
    root = Path(root).resolve()
    nested = current(root)
    if nested is not None:
        yield nested
        return
    window = ReadWindow(root)
    # Only this pure standalone evaluation owns the whole planning interval.
    # Nested/transaction windows keep their existing independent lifetimes.
    with planning_paths._planning_scope():
        token = _ACTIVE.set(window)
        try:
            yield window
        finally:
            try:
                window.close()
            finally:
                _ACTIVE.reset(token)
