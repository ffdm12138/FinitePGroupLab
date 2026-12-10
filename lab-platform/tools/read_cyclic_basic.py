with open('.lake/packages/mathlib/Mathlib/GroupTheory/SpecificGroups/Cyclic/Basic.lean', 'r', encoding='utf-8') as f:
    lines = f.readlines()
for i in range(35, 55):
    safe = lines[i].strip().encode('ascii', 'backslashreplace').decode('ascii')
    print(f'{i+1}: {safe}')
