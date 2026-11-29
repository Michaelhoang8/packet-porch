"""Run core/HTTP/oracle checks and retain exact local execution evidence."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / "runtime/validation"
    output.mkdir(parents=True, exist_ok=True)
    commands = [
        ("node", ["node", "--test", "--test-reporter=tap"]),
        ("syntax", ["node", "--check", "app.js"]),
        (
            "http",
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                "tests",
                "-p",
                "test_*.py",
                "-v",
            ],
        ),
        ("oracle", [sys.executable, "scripts/verify_capture.py"]),
    ]
    results = []
    for name, command in commands:
        run = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        text = run.stdout + run.stderr
        (output / (name + ".txt")).write_text(text, encoding="utf-8", newline="\n")
        item = {
            "name": name,
            "command": command,
            "exit_code": run.returncode,
            "output_sha256": hashlib.sha256(
                text.replace("\r\n", "\n").encode()
            ).hexdigest(),
        }
        if name == "node":
            item["tests"] = int(re.search(r"^# tests (\d+)$", text, re.M)[1])
            item["passed"] = int(re.search(r"^# pass (\d+)$", text, re.M)[1])
            assert item["tests"] == item["passed"] == 40
            assert re.search(r"^# skipped 0$", text, re.M)
        if name == "http":
            assert "Ran 1 test" in text and "\nOK\n" in text
        results.append(item)
        if run.returncode:
            raise RuntimeError(f"{name} failed: {text}")
    source_files = [
        "app.js",
        "style.css",
        "index.html",
        "container.js",
        "core.js",
        "tcp.js",
        "worker.js",
        "run.py",
        "tests/core.test.js",
        "tests/pcapng.test.js",
        "tests/tcp.test.js",
        "tests/worker.test.js",
        "tests/test_server.py",
        "scripts/verify_capture.py",
    ]
    report = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "passed": True,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "node": subprocess.check_output(["node", "--version"], text=True).strip(),
        },
        "checks": results,
        "source_hash_format": "SHA-256 with CRLF normalized to LF",
        "source_hashes": {
            name: hashlib.sha256(
                (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
            for name in source_files
        },
        "browser_scope": "Local browser interaction is separate parent-agent CUA review. Playwright CI runner is authored, not executed by this local validator.",
    }
    (ROOT / "evidence/validation.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        json.dumps(
            {
                "passed": True,
                "node_tests": 40,
                "http_tests": 1,
                "actual_tshark_oracle": True,
            }
        )
    )


if __name__ == "__main__":
    main()
