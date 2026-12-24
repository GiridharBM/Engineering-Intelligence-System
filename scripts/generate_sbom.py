# SPDX-License-Identifier: Apache-2.0

"""Generate a deterministic, offline SBOM from locked Python and frontend dependencies."""

from __future__ import annotations

import hashlib
import json
import sys
import tomllib
from pathlib import Path


def build_sbom(root: Path) -> dict[str, object]:
    uv_lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    python_packages = sorted(
        {
            (str(item["name"]), str(item["version"]))
            for item in uv_lock.get("package", [])
            if "name" in item and "version" in item
        }
    )
    npm_lock = json.loads((root / "web" / "package-lock.json").read_text(encoding="utf-8"))
    npm_packages = sorted(
        {
            (
                str(pkg.get("name", key.rsplit("node_modules/", 1)[-1])),
                str(pkg["version"]),
            )
            for key, pkg in npm_lock.get("packages", {}).items()
            if "node_modules/" in key and "version" in pkg
        }
    )
    payload = {
        "bomFormat": "EIS-SBOM",
        "version": 1,
        "sources": ["uv.lock", "web/package-lock.json"],
        "python_packages": [{"name": n, "version": v} for n, v in python_packages],
        "npm_packages": [{"name": n, "version": v} for n, v in npm_packages],
    }
    payload["digest"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return payload


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    sbom = build_sbom(root)
    text = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    target = root / "docs" / "SBOM.json"
    if "--check" in sys.argv:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print("sbom_error: stale_sbom")
            return 1
        print(f"sbom=ok digest={sbom['digest']}")
        return 0
    target.write_text(text, encoding="utf-8", newline="")
    print(f"sbom=written path={target.relative_to(root)} digest={sbom['digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
