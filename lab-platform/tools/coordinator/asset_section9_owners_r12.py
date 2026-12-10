"""Compare the original full TheoremVal objects in both physically present owner modules."""
import hashlib
import struct
import functools
from pathlib import Path
import strict_evidence_io as io
from protected_math_records import original_need as need, stream_ref
from asset_section9_history_r12 import DUPLICATE_MODULES as FAMILIES
EXPECTED = {'Function.onFun.eq_1': ('22b90fa0ad484a0920b852b43cba8d50c901220c04a092d413b6deebb2366edf', '664426c30dc8f1f8eca9dc5718f275e4672ed200621fd83f0bb59c7857e3c718'), 'DFunLike.coe.hcongr_6': ('073de97131506bb91fb449f3c3f59ae3c8f16a382eb3e0ddba9537a4542a6e87', 'ffe3a359aabc208d7eb45e440f7e13a1bc0fcc74684acdba372c50c861fc808c')}

def module_object(regions, target, *, imports=False):

    def offset(addr, n):
        for a, b, buf, _ in regions:
            if a <= addr and addr + n <= b:
                return (buf, addr - a)
        raise ValueError(('pointer outside original facets', target, hex(addr), n))

    def u64(addr):
        buf, off = offset(addr, 8)
        return struct.unpack_from('<Q', buf, off)[0]

    def byte(addr):
        buf, off = offset(addr, 1)
        return buf[off]

    def tag(addr):
        need(addr % 8 == 0, 'STATIC_OLEAN_OBJECT_LAYOUT')
        return byte(addr + 7)

    def array(addr):
        need(tag(addr) == 246, 'STATIC_OLEAN_OBJECT_LAYOUT')
        size = u64(addr + 8)
        need(size <= u64(addr + 16) <= 1000000, 'STATIC_OLEAN_OBJECT_LAYOUT')
        buf, off = offset(addr + 24, 8 * size)
        return struct.unpack_from('<' + str(size) + 'Q', buf, off)

    @functools.lru_cache(None)
    def nname(addr):
        if addr & 1:
            need(addr == 1, 'STATIC_OLEAN_OBJECT_LAYOUT')
            return ()
        t = tag(addr)
        need(t in (1, 2), 'STATIC_OLEAN_OBJECT_LAYOUT')
        parent = nname(u64(addr + 8))
        if t == 1:
            s = u64(addr + 16)
            need(tag(s) == 249, 'STATIC_OLEAN_OBJECT_LAYOUT')
            n = u64(s + 8)
            need(1 <= n < 8192, 'STATIC_OLEAN_OBJECT_LAYOUT')
            v, o = offset(s + 32, n)
            raw = v[o:o + n]
            need(raw[-1] == 0, 'STATIC_OLEAN_OBJECT_LAYOUT')
            value = raw[:-1].decode()
        else:
            v = u64(addr + 16)
            need(v & 1, 'STATIC_OLEAN_OBJECT_LAYOUT')
            value = str(v >> 1)
        return (*parent, value)

    @functools.lru_cache(None)
    def digest_object(ptr):
        if ptr & 1:
            return hashlib.sha256(b'I' + struct.pack('<Q', ptr >> 1)).digest()
        t = tag(ptr)
        h = hashlib.sha256()
        h.update(bytes([t]))
        if t < 244:
            sz = u64(ptr) >> 32 & 65535
            arity = byte(ptr + 6)
            need(8 + 8 * arity <= sz <= 2048, 'STATIC_OLEAN_OBJECT_LAYOUT')
            h.update(bytes([arity]))
            buf, off = offset(ptr + 8 + 8 * arity, sz - 8 - 8 * arity)
            h.update(buf[off:off + sz - 8 - 8 * arity])
            for i in range(arity):
                h.update(digest_object(u64(ptr + 8 + 8 * i)))
        elif t == 246:
            vals = array(ptr)
            h.update(struct.pack('<Q', len(vals)))
            for x in vals:
                h.update(digest_object(x))
        elif t == 249:
            n = u64(ptr + 8)
            buf, off = offset(ptr + 32, n)
            h.update(buf[off:off + n])
        else:
            raise ValueError(('unexpected static value tag', t))
        return h.digest()
    if imports:
        result = []
        r = regions[0][3]
        need(tag(r) == 0 and byte(r+6) == 5, 'ORIGINAL_MODULEDATA_ABI')
        for item in array(u64(r+8)):
            need(tag(item) == 0 and byte(item+6) == 1, 'BINARY_IMPORT_LAYOUT')
            flags = [byte(item+16+i) for i in range(3)]
            need(all(x in (0,1) for x in flags), 'BINARY_IMPORT_FLAGS')
            result.append({'module':'.'.join(nname(u64(item+8))), 'import_all':bool(flags[0]),
                           'exported':bool(flags[1]), 'meta':bool(flags[2])})
        return result
    matches = []
    for ix, (addr, limit, buf, r) in enumerate(regions):
        need(tag(r) == 0 and byte(r + 6) == 5, 'STATIC_MODULEDATA_ABI')
        names = array(u64(r + 16))
        infos = array(u64(r + 24))
        need(len(names) == len(infos), 'STATIC_MODULEDATA_TABLES')
        for i, d in enumerate(names):
            if '.'.join(nname(d)) != target:
                continue
            entry = infos[i]
            kind = tag(entry)
            need(kind in (0,2) and byte(entry + 6) == 1, 'STATIC_THEOREM_KIND')
            if kind == 0:
                need(ix < 2, 'STATIC_PRIVATE_THEOREM_REQUIRED')
                matches.append({'facet':ix,'table_index':i,'kind':'axiomInfo'})
                continue
            value = u64(entry + 8)
            need(byte(value + 6) == 3, 'STATIC_THEOREMVAL_ARITY')
            sig = [digest_object(u64(value + 8 + 8 * j)).hex() for j in range(3)]
            matches.append({'kind':'thmInfo','facet': ix, 'table_index': i, 'theorem_value_sha256': digest_object(value).hex(), 'fields_sha256': sig})
    need(bool(matches), 'STATIC_THEOREM_NOT_PRESENT')
    return matches

def physical_owners(root, files):
    p = 'work/session/R12-20261119/section9-original-kernel-delta/conflicting_current_olean_values01.json'
    ref = {'path': p, 'bytes': 18764, 'sha256': 'e90dd5cf6668e1f30b751b394e2e06abf54053b5be36dfc9308e9a63d4179dd5'}
    identity = io.exact_json(io.read_ref(root, ref))
    for abi in identity['kind_abi_files']:
        need(stream_ref(root, root / abi['path']) == abi, 'STATIC_ABI_PIN')
    known = {x['path']: x for x in files}
    out = {}
    for target, mods in sorted(FAMILIES.items()):
        readings = {}
        for mod in sorted(mods):
            old = identity['current_module_source_and_olean_bindings'][mod]
            src = old['actual_source']
            need((known[src['path']] if src['path'] in known else stream_ref(root, root / src['path'])) == src, 'STATIC_SOURCE_PIN')
            parts = old['selected_native_facets']
            need(len(parts) == 3 and [x['path'].split('.olean')[-1] for x in parts] == ['', '.server', '.private'], 'STATIC_FACET_SET')
            regions = []
            for part in parts:
                data = io.read_ref(root, part)
                need(0 < len(data) <= 1 << 27 and data[:7] == b'olean\x02\x01', 'STATIC_FACET_ABI')
                addr, r = struct.unpack_from('<QQ', data, 80)
                need(addr % 65536 == 0 and addr < r < addr + len(data), 'STATIC_REGION')
                regions.append((addr, addr + len(data), data, r))
            matches = module_object(regions, target)
            need([x['facet'] for x in matches]==[0,1,2] and matches[-1]['kind']=='thmInfo','STRONGEST_PRIVATE_THMINFO')
            last = matches[-1]
            a, b = EXPECTED[target]
            need(last['theorem_value_sha256'] == a and last['fields_sha256'][1] == b, 'ORIGINAL_THEOREMVAL_OR_PROOF')
            readings[mod] = {'selected_facets': parts, 'source': src, 'physical_occurrences': matches}
        out[target] = readings
    return out

def binary_imports(root, module, ref):
    data = io.read_ref(root, ref)
    need(0 < len(data) <= 1 << 27 and data[:7] == b'olean\x02\x01', 'BINARY_MODULE_FACET')
    addr, r = struct.unpack_from('<QQ',data,80)
    need(addr%65536 == 0 and addr<r<addr+len(data), 'BINARY_MODULE_REGION')
    return module_object([(addr,addr+len(data),data,r)],module,imports=True)
