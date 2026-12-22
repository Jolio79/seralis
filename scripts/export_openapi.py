"""Export canonical OpenAPI 3.1 schema from FastAPI to openapi.json for TypeScript codegen."""

from __future__ import annotations

import json
from pathlib import Path

from seralis.api import create_app


def export_openapi(out_path: Path | None = None) -> Path:
    target = out_path or (Path(__file__).resolve().parents[1] / "openapi.json")
    app = create_app()
    schema = app.openapi()
    target.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    return target


if __name__ == "__main__":
    written = export_openapi()
    print(f"OpenAPI schema exported: {written}")
