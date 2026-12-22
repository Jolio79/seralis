"""Export a 100 % synthetic RFC 5737 demo JSON snapshot for the static frontend demo mode."""

from __future__ import annotations

import json
from pathlib import Path

from seralis.api.routes_pqc import demo_rfc5737


def export_demo_snapshot(out_path: Path | None = None) -> Path:
    repo_root = Path(__file__).resolve().parents[1]
    target = out_path or (repo_root / "frontend" / "public" / "demo" / "rfc5737_demo.json")
    snapshot = demo_rfc5737()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(snapshot.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    return target


if __name__ == "__main__":
    written = export_demo_snapshot()
    print(f"Demo RFC 5737 snapshot exported: {written}")
