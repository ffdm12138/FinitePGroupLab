import os
target = 'isCyclic_iff_exists_zpowers_eq_top'
for root, dirs, files in os.walk('.lake/packages/mathlib/Mathlib'):
    for fn in files:
        if fn.endswith('.lean'):
            p = os.path.join(root, fn)
            with open(p, 'r', encoding='utf-8', errors='ignore') as f:
                if target in f.read():
                    print(p)
