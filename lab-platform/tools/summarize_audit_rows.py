import json
from pathlib import Path

def main():
    theorems_path = Path("docs/registry/theorems.jsonl")
    rows = []
    with open(theorems_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))

    print(f"Total registered rows: {len(rows)}")

    # Analyze by chapter
    chapters = {}
    for r in rows:
        ch = r.get("chapter", "unknown")
        chapters.setdefault(ch, []).append(r)

    for ch, ch_rows in sorted(chapters.items()):
        print(f"Chapter {ch}: {len(ch_rows)} items")
        for r in ch_rows:
            tid = r.get("theorem_id")
            cm = r.get("completion_matrix", {})
            proof_term = r.get("proof_terminal_status") or cm.get("proof_terminal_status", "")
            truth_status = cm.get("truth_status", "")
            build_status = cm.get("build_status", "")
            print(f"  {tid:15} | proof_terminal={proof_term:28} | truth={truth_status:18} | build={build_status}")

if __name__ == "__main__":
    main()
