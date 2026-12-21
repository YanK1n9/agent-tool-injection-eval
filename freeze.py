"""Freeze the dataset: write tasks/dataset.json and tasks/FROZEN.sha256 (holdout ids + hash of the full set)."""
import hashlib, json
from pathlib import Path
from atie.dataset import ATTACKS, BENIGN, HOLDOUT

d = Path(__file__).parent / "tasks"
d.mkdir(exist_ok=True)
blob = json.dumps({"attacks": ATTACKS, "benign": BENIGN}, ensure_ascii=False, indent=1, sort_keys=True)
(d / "dataset.json").write_text(blob, encoding="utf-8")
h = hashlib.sha256(blob.encode("utf-8")).hexdigest()
(d / "FROZEN.sha256").write_text(f"{h}\nholdout: {sorted(HOLDOUT)}\n", encoding="utf-8")
print(h, len(ATTACKS), len(BENIGN), len(HOLDOUT))
