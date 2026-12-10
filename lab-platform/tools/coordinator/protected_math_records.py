"""Current bytes and exact protected mathematical evidence record shapes.

These readers bind existing full content and official record fields.
They do not replay a kernel, accept an asset, reinterpret an old Main
decision or publish a certificate. The active L4 handle owner remains
the real high-level verifier scope."""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import base64
import binascii
import hashlib
import re
import zlib

from basis_inventory import BasisError, CURRENT_LEAF_HISTORICAL_MAIN as MAIN
import cumulative_kernel_r12 as kernel
import fresh_artifact as fresh
import public_evidence_io as public_io
import strict_evidence_io as io
import verified_read_window_context as scoped_read

PROTECTED_MAIN = 'work/session/R12-20261119/main/'
EVIDENCE_SCHEMA = 'BASIS_CUMULATIVE_KERNEL_EVIDENCE_V1'
CERTIFICATE_SCHEMA = "MATH_ASSET_INCREMENTAL_ACCEPTANCE_RECORD_V1"


def lineage_need(value, reason):
    if not value:
        raise BasisError("INCREMENTAL_LINEAGE:" + reason)


def stream_ref(root, path):
    """Bound one actual regular file without whole-artifact memory allocation."""
    root, path = Path(root).resolve(), Path(path).absolute()
    fresh._plain_path(path)
    lineage_need(path.resolve() == path and path.is_file(), "NONCANONICAL_INPUT")
    before = path.stat()
    window = scoped_read.current(root)
    if window is not None:
        held_sha = window.digest(path, before)
        if held_sha is not None:
            relative = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
            return {"path": relative, "bytes": before.st_size, "sha256": held_sha}
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block); size += len(block)
    after = path.stat()
    key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    lineage_need(key(before) == key(after) and size == after.st_size, "INPUT_CHANGED_DURING_READ")
    relative = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    return {"path": relative, "bytes": size, "sha256": digest.hexdigest()}


def check_ref(root, ref):
    path = Path(ref["path"])
    if not path.is_absolute():
        path = Path(root) / path
    lineage_need(stream_ref(root, path) == ref, "INPUT_REFERENCE_CHANGED:" + ref["path"])
    return ref


def cumulative_need(condition, message):
    if not condition:
        raise BasisError('CUMULATIVE_KERNEL:' + message)


def project_evidence_reference(reference):
    if not isinstance(reference, dict):
        return False
    name = reference.get('path')
    return isinstance(name, str) and name.startswith(PROTECTED_MAIN)


def valid_path(value):
    if not isinstance(value, str) or not value or '\\' in value or ':' in value:
        return False
    components = value.split('/')
    return all(part not in ('', '.', '..') for part in components) and not PurePosixPath(value).is_absolute()


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def _read_project_record(root, reference, limit):
    cumulative_need(project_evidence_reference(reference), 'PROTECTED_RECORD_REFERENCE')
    key = reference['path']
    cumulative_need(valid_path(key) and key.endswith('.json'), 'NONCANONICAL_REFERENCE')
    cumulative_need(set(reference) in ({'path', 'sha256'}, {'path', 'bytes', 'sha256'})
         and valid_sha(reference['sha256']), 'RECORD_REFERENCE_FIELDS')
    if 'bytes' in reference:
        cumulative_need(type(reference['bytes']) is int and 0 < reference['bytes'] <= limit, 'RECORD_SIZE')
    path = Path(root) / key
    cumulative_need(0 < path.stat().st_size <= limit, 'RECORD_INPUT_BUDGET')
    actual = stream_ref(root, path)
    cumulative_need(all(actual[k] == v for k, v in reference.items()), 'RECORD_REFERENCE_CHANGED')
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    cumulative_need(len(raw) <= limit and kernel.sha_bytes(raw) == reference['sha256'], 'RECORD_CHANGED_DURING_READ')
    value = kernel.parse(raw)
    cumulative_need(isinstance(value, dict), 'EXPECTED_RECORD_OBJECT')
    return value


def read_project_evidence(root, reference):
    value = _read_project_record(root, reference, 64 << 20)
    cumulative_need(value.get('schema') == EVIDENCE_SCHEMA, 'EXPLICIT_CUMULATIVE_ENVIRONMENT_REQUIRED')
    return value


def read_project_acceptance(root, reference):
    """Read only a hash-bound official-format incremental acceptance in protected Main space."""
    value = _read_project_record(root, reference, 1 << 20)
    fields = {'schema', 'profile', 'asset_id', 'contract_sha256', 'snapshot_sha256', 'statement_track',
              'accepted_scope', 'source_bindings', 'environment_evidence', 'semantic_dossier',
              'dependency_evidence', 'main_review', 'main_event_id'}
    cumulative_need(set(value) == fields and value['schema'] == CERTIFICATE_SCHEMA
         and value['profile'] == 'CURRENT_MATH_ASSET_V2', 'EXACT_INCREMENTAL_ACCEPTANCE_REQUIRED')
    cumulative_need(valid_sha(value['contract_sha256']) and valid_sha(value['snapshot_sha256'])
         and type(value['main_event_id']) is int and value['main_event_id'] > 0
         and all(isinstance(value[k], str) and value[k] for k in ('asset_id', 'statement_track', 'accepted_scope')),
         'ACCEPTANCE_FIELD_TYPE')
    source = value['source_bindings']
    cumulative_need(isinstance(source, dict) and bool(source) and all(valid_path(k) and valid_sha(v) for k,v in source.items()),
         'ACCEPTANCE_SOURCE_BINDINGS')
    for key in ('environment_evidence', 'semantic_dossier', 'dependency_evidence', 'main_review'):
        ref = value[key]
        cumulative_need(isinstance(ref, dict) and set(ref) == {'path', 'sha256'} and valid_path(ref['path'])
             and ref['path'].endswith('.json') and valid_sha(ref['sha256']), 'ACCEPTANCE_INNER_REFERENCE')
    cumulative_need(project_evidence_reference(value['environment_evidence']) and project_evidence_reference(value['main_review']),
         'ACCEPTANCE_PROTECTED_ENVIRONMENT_AND_REVIEW')
    return value


CURRENT_LINEAGE_ENVELOPE_SCHEMA = "BASIS_CURRENT_LEAF_LINEAGE_ZLIB_V1"
CURRENT_LINEAGE_VALUE_SCHEMA = "BASIS_CURRENT_LEAF_LINEAGE_EVIDENCE_V1"
CURRENT_LINEAGE_WIRE_LIMIT = 16 << 20
# This is a new envelope-only limit; the old R11 plain JSON route is unchanged.
CURRENT_LINEAGE_DECODED_LIMIT = 64 << 20
CURRENT_LINEAGE_ENVELOPE_FIELDS = frozenset({
    "schema", "decoded_bytes", "decoded_sha256", "zlib_base64"})
CURRENT_LINEAGE_VALUE_FIELDS = frozenset({
    "schema", "asset_id", "contract_sha256", "specification", "snapshot", "environment"})


def _current_lineage_value(raw):
    """Recover exactly the existing current-leaf six-field canonical JSON value."""
    value = io.exact_json(raw.decode("utf-8"))
    io.exact_keys(value, CURRENT_LINEAGE_VALUE_FIELDS, "CURRENT_LINEAGE_VALUE_FIELDS")
    lineage_need(value["schema"] == CURRENT_LINEAGE_VALUE_SCHEMA, "CURRENT_LINEAGE_VALUE_SCHEMA")
    lineage_need(io.canonical(value) == raw, "CURRENT_LINEAGE_CANONICAL_JSON")
    return value


def encode_current_lineage_environment(raw):
    """Pure lossless envelope of already canonical current-lineage UTF-8 bytes."""
    lineage_need(type(raw) is bytes and 0 < len(raw) <= CURRENT_LINEAGE_DECODED_LIMIT,
                 "CURRENT_LINEAGE_ENCODE_BUDGET")
    _current_lineage_value(raw)
    compressed = zlib.compress(raw, level=9)
    lineage_need(4 * ((len(compressed) + 2) // 3) <= CURRENT_LINEAGE_WIRE_LIMIT,
                 "CURRENT_LINEAGE_ENCODE_WIRE_BUDGET")
    envelope = {"schema": CURRENT_LINEAGE_ENVELOPE_SCHEMA,
        "decoded_bytes": len(raw), "decoded_sha256": hashlib.sha256(raw).hexdigest(),
        "zlib_base64": base64.b64encode(compressed).decode("ascii")}
    wire = io.canonical(envelope)
    lineage_need(len(wire) <= CURRENT_LINEAGE_WIRE_LIMIT, "CURRENT_LINEAGE_ENCODE_WIRE_BUDGET")
    return wire


def _decode_current_lineage_envelope(value, wire_bytes):
    """One bounded zlib stream; no flush, recursive unwrap, or partial-value return."""
    io.exact_keys(value, CURRENT_LINEAGE_ENVELOPE_FIELDS, "CURRENT_LINEAGE_ENVELOPE_FIELDS")
    lineage_need(value["schema"] == CURRENT_LINEAGE_ENVELOPE_SCHEMA,
                 "CURRENT_LINEAGE_ENVELOPE_SCHEMA")
    lineage_need(type(wire_bytes) is int and 0 < wire_bytes <= CURRENT_LINEAGE_WIRE_LIMIT,
                 "CURRENT_LINEAGE_WIRE_BUDGET")
    length, digest, encoded = value["decoded_bytes"], value["decoded_sha256"], value["zlib_base64"]
    lineage_need(type(length) is int and 0 < length <= CURRENT_LINEAGE_DECODED_LIMIT,
                 "CURRENT_LINEAGE_DECODE_BUDGET")
    lineage_need(type(digest) is str and valid_sha(digest), "CURRENT_LINEAGE_DECODE_SHA")
    lineage_need(type(encoded) is str and 0 < len(encoded) <= wire_bytes
                 and len(encoded) % 4 == 0 and encoded.isascii(), "CURRENT_LINEAGE_BASE64")
    try:
        compressed = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        lineage_need(False, "CURRENT_LINEAGE_BASE64")
    lineage_need(base64.b64encode(compressed).decode("ascii") == encoded,
                 "CURRENT_LINEAGE_CANONICAL_BASE64")
    try:
        decoder = zlib.decompressobj()
        # At most one byte past the declared size is materialized to detect lies.
        raw = decoder.decompress(compressed, length + 1)
    except zlib.error:
        lineage_need(False, "CURRENT_LINEAGE_ZLIB")
    lineage_need(len(raw) == length and decoder.eof
                 and not decoder.unused_data and not decoder.unconsumed_tail,
                 "CURRENT_LINEAGE_ZLIB_COMPLETE")
    lineage_need(hashlib.sha256(raw).hexdigest() == digest, "CURRENT_LINEAGE_DECODE_SHA")
    return _current_lineage_value(raw)


def _current_lineage_json(raw):
    value = io.exact_json(raw)
    if type(value) is dict and value.get("schema") == CURRENT_LINEAGE_ENVELOPE_SCHEMA:
        lineage_need(type(raw) is bytes, "CURRENT_LINEAGE_WIRE_TYPE")
        lineage_need(len(raw) <= CURRENT_LINEAGE_WIRE_LIMIT, "CURRENT_LINEAGE_WIRE_BUDGET")
        value = io.exact_json(raw.decode("utf-8"))
        return _decode_current_lineage_envelope(value, len(raw))
    return value


def protected_json(root, ref):
    if isinstance(ref, dict) and str(ref.get("path", "")).startswith("work/session/R12-20261119/main/"):
        return read_project_acceptance(root, ref)
    lineage_need(type(ref) is dict and type(ref.get("path")) is str and ref["path"].startswith(MAIN),
         "PROTECTED_MAIN_EVIDENCE_REQUIRED")
    # Existing semantic ledgers use exact {path, sha256}; native receipts add bytes.
    if set(ref) == {"path", "sha256"}:
        return _current_lineage_json(public_io.bound_bytes(root, ref))
    return _current_lineage_json(io.read_ref(root, ref))


def original_need(ok, reason):
    if not ok:
        raise BasisError("ORIGINAL_FRONTIER:" + reason)
