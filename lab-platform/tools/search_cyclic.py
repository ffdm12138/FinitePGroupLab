with open('.lake/packages/mathlib/Mathlib/GroupTheory/SpecificGroups/Cyclic.lean', 'r', encoding='utf-8') as f:
    for line in f:
        if 'isCyclic' in line and ('theorem' in line or 'lemma' in line or 'def' in line):
            print(line.strip().encode('ascii', 'backslashreplace').decode('ascii'))
