import os, hashlib, re, json

files = [
  'FinitePGroups/Preliminaries/BlackburnClassThreeFibre.lean',
  'FinitePGroups/Preliminaries/ClassLtPRegularExtra.lean',
  'FinitePGroups/Preliminaries/Cor313Companions.lean',
  'FinitePGroups/Preliminaries/D21MetacyclicFibres.lean',
  'FinitePGroups/Preliminaries/D22D23D24Fibres.lean',
  'FinitePGroups/Preliminaries/D23D24RegularFibres.lean',
  'FinitePGroups/Preliminaries/D26TypeInvariantFibres.lean',
  'FinitePGroups/Preliminaries/D27DualFibres.lean',
  'FinitePGroups/Preliminaries/D27SemanticClosure.lean',
  'FinitePGroups/Preliminaries/D27TypeInvariantGate.lean',
  'FinitePGroups/Preliminaries/D2xDerivedSlice.lean',
  'FinitePGroups/Preliminaries/GaussGeomSumCorollaries.lean'
]

all_lean = []
for root, dirs, fnames in os.walk('FinitePGroups'):
    for fn in fnames:
        if fn.endswith('.lean'):
            all_lean.append(os.path.join(root, fn).replace('\\', '/'))

file_results = []
total_lines = 0
total_sorries = 0
total_admits = 0
total_consumers = 0

for path in files:
    if not os.path.exists(path):
        print(f'MISSING: {path}')
        continue
    with open(path, 'rb') as f:
        content_bytes = f.read()
    content = content_bytes.decode('utf-8', errors='replace')
    lines = len(content.splitlines())
    sha = hashlib.sha256(content_bytes).hexdigest()
    sorries = len(re.findall(r'\bsorry\b', content))
    admits = len(re.findall(r'\badmit\b', content))

    mod_name = path.replace('/', '.').replace('\\', '.')
    if mod_name.endswith('.lean'):
        mod_name = mod_name[:-5]

    consumers = []
    for other in all_lean:
        if other == path:
            continue
        with open(other, 'r', encoding='utf-8', errors='replace') as of:
            txt = of.read()
            if mod_name in txt:
                consumers.append(other)

    total_lines += lines
    total_sorries += sorries
    total_admits += admits
    total_consumers += len(consumers)

    file_results.append({
        'path': path,
        'lines': lines,
        'sorries': sorries,
        'admits': admits,
        'consumers': consumers,
        'sha256': sha,
        'recommendation': 'EXCLUDE_FROM_FULL_CERTIFICATION'
    })

print(f'Audited {len(file_results)} files: total lines {total_lines}, sorries {total_sorries}, admits {total_admits}, consumers {total_consumers}')
for r in file_results:
    print(f"  {r['path']}: {r['lines']} lines, {r['sorries']} sorries, consumers={len(r['consumers'])}")

out_dir = 'work/program/INFRA/P0-COV-PRELIMINARIES-1'
os.makedirs(out_dir, exist_ok=True)
audit_data = {
    'task_id': 'TASK-LF-P0-COV-PRELIMINARIES-1',
    'batch': 'PRELIMINARIES-1',
    'files': file_results,
    'summary': {
        'total_files': len(file_results),
        'total_lines': total_lines,
        'total_sorries': total_sorries,
        'total_admits': total_admits,
        'total_consumers': total_consumers,
        'overall_recommendation': 'EXCLUDE_FROM_FULL_CERTIFICATION'
    }
}
with open(os.path.join(out_dir, 'coverage-audit.json'), 'w', encoding='utf-8') as f:
    json.dump(audit_data, f, indent=2)

audit_sha = hashlib.sha256(open(os.path.join(out_dir, 'coverage-audit.json'), 'rb').read()).hexdigest()
print('coverage-audit.json sha256:', audit_sha)
