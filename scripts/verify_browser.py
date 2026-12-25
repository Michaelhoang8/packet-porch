"""CI browser regression and actual recording; local interactive QA uses a browser.

Writes runtime/browser artifacts. Assertions test the running app, downloaded
bytes and stale-read boundaries; screenshots alone are not a correctness oracle.
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "runtime/browser"
URL = "http://127.0.0.1:8876"


def metadata_fixture(name):
    """Independent minimal PCAPNG writer for an untrusted interface-name check."""

    def block(kind, body):
        length = len(body) + 12
        return struct.pack("<II", kind, length) + body + struct.pack("<I", length)

    encoded = name.encode()
    option = struct.pack("<HH", 2, len(encoded)) + encoded
    option += bytes((-len(encoded)) % 4) + bytes(4)
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(
        1, struct.pack("<HHI", 1, 0, 65535) + option
    )


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    checks, errors = [], []
    server = subprocess.Popen(
        [sys.executable, "run.py", "--port", "8876"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("Preview exited before becoming ready.")
            try:
                with urllib.request.urlopen(URL, timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Preview startup timeout.")
        with sync_playwright() as browser_api:
            browser = browser_api.chromium.launch()
            context = browser.new_context(
                viewport={"width": 1440, "height": 1080},
                record_video_dir=str(OUTPUT / "video"),
                record_video_size={"width": 1440, "height": 1080},
            )
            page = context.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(URL)
            expect(page.locator("body")).to_have_attribute("data-state", "ready")
            expect(page.locator("#connection-list .connection")).to_have_count(3)
            expect(page.locator("#total-packets")).to_have_text("989")
            checks.append("real_capture_loaded_989_packets_three_connections")
            page.screenshot(path=str(OUTPUT / "sequence.png"), full_page=True)

            page.locator("#connection-list .connection").nth(1).click()
            expect(page.locator("#event-list .event")).to_have_count(4)
            page.locator("#event-list .event").filter(
                has_text="No room left"
            ).first.click()
            expect(page.locator("#packet-title")).to_have_text("Packet 25 · TCP")
            expect(page.locator("#packet-fields")).to_contain_text("window 0")
            checks.append("zero_window_evidence_navigates_exact_source_packet")
            page.screenshot(path=str(OUTPUT / "zero-window.png"), full_page=True)
            page.locator('[data-view="packets"]').click()
            page.locator("#packet-filter").select_option("evidence")
            expect(page.locator("#packet-rows tr")).to_have_count(4)
            with page.expect_download() as downloaded:
                page.locator("#csv").click()
            csv_path = OUTPUT / "filtered.csv"
            downloaded.value.save_as(csv_path)
            lines = csv_path.read_text().splitlines()
            assert len(lines) == 5
            checks.append("filtered_csv_saved_with_four_evidence_records")

            page.locator("#connection-list .connection").first.click()
            page.locator('[data-view="stream"]').click()
            page.locator("#stream-direction").select_option("1")
            expect(page.locator("#stream-status")).to_contain_text("196,608")
            with page.expect_download() as downloaded:
                page.locator("#stream-download").click()
            stream_path = OUTPUT / "observed.bin"
            downloaded.value.save_as(stream_path)
            assert (
                hashlib.sha256(stream_path.read_bytes()).hexdigest()
                == "ac077afd7df8ef85d6744524c3399241753b44dbed04d23cc5718bbf82cb4cfb"
            )
            checks.append("actual_observed_stream_download_matches_sender_sha256")
            page.screenshot(path=str(OUTPUT / "observed-bytes.png"), full_page=True)
            with page.expect_download() as downloaded:
                page.locator("#export").click()
            report_path = OUTPUT / "report.json"
            downloaded.value.save_as(report_path)
            report = json.loads(report_path.read_text())
            assert (
                report["source"]["sha256"]
                == "9d4bbd89e3f84b0909196d8405146a2e626c9aff190c06806e40c05d6d70297f"
            )
            assert len(report["capture"]["packets"]) == 989
            assert len(report["analysis"]["connections"]) == 3
            assert "bytes" not in report["capture"]["packets"][0]
            checks.append("downloaded_report_bound_to_actual_source_and_analysis")

            page.locator("#file").set_input_files(
                {
                    "name": "invalid.pcapng",
                    "mimeType": "application/octet-stream",
                    "buffer": b"invalid capture file",
                }
            )
            expect(page.locator("#status")).to_contain_text("Read failed")
            expect(page.locator("#capture-name")).to_have_text("local-tcp.pcapng")
            checks.append("invalid_replacement_preserves_loaded_capture")
            page.evaluate("""() => {
                const original = File.prototype.arrayBuffer;
                File.prototype.arrayBuffer = function() {
                    return new Promise((resolve) => { window.finishSlowRead = async () => resolve(await original.call(this)); });
                };
                window.restoreRead = () => { File.prototype.arrayBuffer = original; };
            }""")
            page.locator("#file").set_input_files(ROOT / "captures/local-tcp.pcap")
            expect(page.locator("#cancel")).to_be_visible()
            page.locator("#cancel").click()
            page.evaluate(
                "async () => { await window.finishSlowRead(); window.restoreRead(); }"
            )
            expect(page.locator("#status")).to_contain_text("Read cancelled")
            expect(page.locator("#capture-name")).to_have_text("local-tcp.pcapng")
            checks.append("cancelled_delayed_read_cannot_replace_current_capture")
            page.locator("#file").set_input_files(ROOT / "captures/local-tcp.pcap")
            expect(page.locator("#capture-name")).to_have_text("local-tcp.pcap")
            expect(page.locator("#total-packets")).to_have_text("989")
            checks.append("classic_pcap_upload_retains_989_records")
            page.locator("#sample").click()
            expect(page.locator("#capture-name")).to_have_text("local-tcp.pcapng")
            page.locator("#connection-list .connection").nth(2).click()
            expect(page.locator("#connection-state")).to_have_text("RESET")
            page.locator("#event-list .event").filter(has_text="Hung up").click()
            expect(page.locator("#packet-title")).to_have_text("Packet 989 · TCP")
            checks.append("reset_evidence_navigates_packet_989")
            page.screenshot(path=str(OUTPUT / "reset.png"), full_page=True)

            page.locator("#capture-details").click()
            expect(page.locator("#metadata-fields")).to_contain_text(
                "9d4bbd89e3f84b0909196d8405146a2e626c9aff190c06806e40c05d6d70297f"
            )
            page.get_by_role("button", name="Load made-up odd cases").click()
            expect(page.locator("#capture-name")).to_have_text(
                "synthetic-edge-cases.pcap"
            )
            expect(page.locator("#source-note")).to_contain_text("Made-up")
            checks.append("synthetic_fixture_label_is_distinct_from_actual_capture")

            untrusted_name = "<img src=x onerror=alert(1)>"
            page.locator("#file").set_input_files(
                {
                    "name": "untrusted-name.pcapng",
                    "mimeType": "application/octet-stream",
                    "buffer": metadata_fixture(untrusted_name),
                }
            )
            expect(page.locator("#capture-name")).to_have_text("untrusted-name.pcapng")
            expect(page.locator("#packet-title")).to_have_text("Packet bytes")
            expect(page.locator("#byte-range")).to_have_text("No packet selected")
            expect(page.locator("#byte-next")).to_be_disabled()
            page.locator("#capture-details").click()
            expect(page.locator("#metadata-fields")).to_contain_text(untrusted_name)
            expect(page.locator("#metadata-fields img")).to_have_count(0)
            page.locator("#metadata-close").click()
            checks.append("untrusted_interface_markup_rendered_as_literal_text")

            for width in [390, 768, 1440]:
                page.set_viewport_size({"width": width, "height": 900})
                page.locator("#sample").click()
                expect(page.locator("body")).to_have_attribute("data-state", "ready")
                expect(page.locator("#capture-name")).to_have_text("local-tcp.pcapng")
                for view in ["sequence", "packets", "stream"]:
                    page.locator(f'[data-view="{view}"]').click()
                    dimensions = page.evaluate(
                        "({viewport: innerWidth, document: document.documentElement.scrollWidth})"
                    )
                    assert dimensions["document"] <= dimensions["viewport"], (
                        width,
                        view,
                        dimensions,
                    )
                    checks.append(f"{width}px_{view}_no_page_overflow")
                if width == 390:
                    page.locator('[data-view="sequence"]').click()
                    page.screenshot(path=str(OUTPUT / "mobile.png"), full_page=True)
            assert not errors, errors
            checks.append("zero_uncaught_javascript_errors")
            context.close()
            browser.close()
        report = {
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "passed": True,
            "checks": checks,
            "javascript_errors": errors,
            "scope": "Actual Chromium in CI; desktop and viewport emulation, not physical devices.",
        }
        (OUTPUT / "results.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, indent=2))
    finally:
        server.terminate()
        server.wait(timeout=10)


if __name__ == "__main__":
    main()
