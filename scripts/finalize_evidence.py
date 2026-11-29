"""Hash original CUA screenshots and source/evidence inventory after review.

Requires Pillow for image dimensions only; does not alter screenshot bytes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
VIEWS = {
    "sequence.jpg": "Actual isolated 989-packet capture: connection ladder and original packet bytes.",
    "zero-window.jpg": "Actual receiver flow control: connection two and zero-window packet 25.",
    "observed-bytes.jpg": "Actual first transfer: 196608 contiguous observed payload bytes.",
    "reset.jpg": "Actual local reset: connection three and source packet 989; 1280 by 720 viewport recapture (document width 1265).",
    "metadata.jpg": "Source SHA-256, interface and clock/analysis boundaries in running app.",
    "mobile.jpg": "Running app at a narrow viewport; internal ladder/byte scrolling is intentional.",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    entries = []
    for name, description in VIEWS.items():
        path = ROOT / "docs/screenshots" / name
        with Image.open(path) as source:
            assert source.format == "JPEG"
            width, height = source.size
        entries.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "description": description,
                "width": width,
                "height": height,
                "bytes": path.stat().st_size,
                "sha256": digest(path),
            }
        )
    report = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "method": "Original JPEG bytes from parent-agent CUA review after the dark Sora/Roboto Mono typography pass; no image editing.",
        "browser_review": "../../evidence/browser-review.json",
        "presentation_sha256": {
            name: digest(ROOT / name)
            for name in ["style.css", "app.js", "index.html", "run.py"]
        },
        "source_sha256": digest(ROOT / "captures/local-tcp.pcapng"),
        "views": entries,
        "recording": "Actual WebM is configured in CI browser artifacts; no local recording claimed.",
    }
    (ROOT / "docs/screenshots/manifest.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    paths = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(
            part
            in {
                ".git",
                "node_modules",
                "runtime",
                ".runtime",
                ".ruff_cache",
                "__pycache__",
            }
            for part in path.relative_to(ROOT).parts
        ):
            continue
        if path.name == "inventory.json":
            continue
        payload = path.read_bytes()
        encoding = "exact-bytes"
        if (
            path.suffix not in {".pcap", ".pcapng", ".jpg", ".png", ".mp4", ".ttf"}
            and not path.relative_to(ROOT).as_posix().startswith("assets/fonts/")
            and path.name != "capture-stderr.txt"
        ):
            try:
                payload = payload.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
                encoding = "utf8-lf"
            except UnicodeDecodeError:
                pass
        paths.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "hash_encoding": encoding,
            }
        )
    inventory = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "files": sorted(paths, key=lambda item: item["path"]),
    }
    (ROOT / "evidence/inventory.json").write_text(
        json.dumps(inventory, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps({"screenshots": len(entries), "files": len(paths)}))


if __name__ == "__main__":
    main()
