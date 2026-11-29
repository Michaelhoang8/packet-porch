"""Reconcile the app's output against actual tshark, source hashes and TCP payloads.

Expected packet metadata comes from tshark, not any application helper. A separate
Python reconstruction reduces tshark sequence/payload fields to application hashes.
The retained capture is original traffic; malformed/overlap cases are labeled tests.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import subprocess
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "packet-porch-capture:4.6.9"
FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.cap_len",
    "frame.len",
    "frame.interface_id",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.flags",
    "tcp.window_size_value",
    "tcp.len",
    "tcp.stream",
    "tcp.analysis.zero_window",
    "tcp.flags.reset",
    "tcp.analysis.acks_frame",
    "tcp.analysis.ack_rtt",
    "tcp.payload",
]


def main():
    runtime = ROOT / "runtime"
    runtime.mkdir(exist_ok=True)
    source = json.loads((ROOT / "captures/provenance.json").read_text(encoding="utf-8"))
    for name, metadata in source["files"].items():
        data = (ROOT / "captures" / name).read_bytes()
        assert (
            len(data) == metadata["bytes"]
            and hashlib.sha256(data).hexdigest() == metadata["sha256"]
        ), name
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--read-only",
        "--mount",
        f"type=bind,source={ROOT},target=/project,readonly",
        "--entrypoint",
        "tshark",
        IMAGE,
        "-2",
        "-r",
        "captures/local-tcp.pcapng",
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
    ]
    for field in FIELDS:
        command += ["-e", field]
    tool_version = subprocess.check_output(
        command[: command.index(IMAGE) + 1] + ["--version"], cwd=ROOT, text=True
    ).splitlines()[0]
    assert tool_version == source["tools"]["tshark"], tool_version
    raw_csv = subprocess.check_output(command, cwd=ROOT)
    (runtime / "tshark.csv").write_bytes(raw_csv)
    expected = list(csv.DictReader(io.StringIO(raw_csv.decode())))
    output = subprocess.check_output(
        ["node", "scripts/analyze.mjs", "captures/local-tcp.pcapng"], cwd=ROOT
    )
    (runtime / "analysis.json").write_bytes(output)
    actual = json.loads(output)
    packets = actual["capture"]["packets"]
    assert len(packets) == len(expected) == 989
    flags = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
    stream_mapping = {}
    for packet, row in zip(packets, expected):
        assert packet["id"] == int(row["frame.number"])
        assert int(packet["timestampNs"]) == int(
            Decimal(row["frame.time_epoch"]) * 1000000000
        )
        for app_field, tshark_field in [
            ("capturedBytes", "frame.cap_len"),
            ("wireBytes", "frame.len"),
            ("interfaceId", "frame.interface_id"),
            ("sourcePort", "tcp.srcport"),
            ("destinationPort", "tcp.dstport"),
        ]:
            assert packet[app_field] == int(row[tshark_field]), (
                packet["id"],
                app_field,
            )
        assert (
            packet["source"] == row["ip.src"] and packet["destination"] == row["ip.dst"]
        )
        for app_field, tshark_field in [
            ("sequence", "tcp.seq_raw"),
            ("acknowledgment", "tcp.ack_raw"),
            ("window", "tcp.window_size_value"),
            ("payloadBytes", "tcp.len"),
        ]:
            assert packet["tcp"][app_field] == int(row[tshark_field]), (
                packet["id"],
                app_field,
            )
        value = int(row["tcp.flags"], 16)
        assert packet["tcp"]["flags"] == [
            flag for index, flag in enumerate(flags) if value & (1 << index)
        ]
        connection = actual["analysis"]["byPacket"][str(packet["id"])]["connectionId"]
        stream_mapping.setdefault(row["tcp.stream"], connection)
        assert stream_mapping[row["tcp.stream"]] == connection
    assert len(set(stream_mapping.values())) == len(stream_mapping) == 3
    zero_window = [
        int(row["frame.number"]) for row in expected if row["tcp.analysis.zero_window"]
    ]
    resets = [
        int(row["frame.number"])
        for row in expected
        if row["tcp.flags.reset"].lower() in ("1", "true")
    ]
    events = actual["analysis"]["events"]
    assert [
        event["packetId"] for event in events if event["type"] == "zero-window"
    ] == zero_window
    assert [event["packetId"] for event in events if event["type"] == "reset"] == resets
    sample_count = 0
    for connection in actual["analysis"]["connections"]:
        for sample in connection["rttSamples"]:
            row = expected[sample["ackPacketId"] - 1]
            assert int(row["tcp.analysis.acks_frame"]) == sample["sentPacketId"], sample
            assert (
                abs(
                    float(Decimal(row["tcp.analysis.ack_rtt"]) * 1000)
                    - sample["milliseconds"]
                )
                < 1e-8
            ), sample
            sample_count += 1
    assert sample_count == 485, "Frozen corpus ACK-sample regression"

    # Independent sequence/payload reduction from tshark data; no app segment list.
    payload_results = []
    for scenario in source["scenarios"]:
        port = str(scenario["port"])
        records = (
            [
                row
                for row in expected
                if row["tcp.dstport"] == port and row["tcp.payload"]
            ]
            if "payload_sha256" in scenario
            else [
                row
                for row in expected
                if row["tcp.srcport"] == port and row["tcp.payload"]
            ]
        )
        assert records
        base = int(records[0]["tcp.seq_raw"])
        observed = {}
        for row in records:
            sequence = (int(row["tcp.seq_raw"]) - base) % (2**32)
            payload = bytes.fromhex(row["tcp.payload"].replace(":", ""))
            assert len(payload) == int(row["tcp.len"])
            for index, value in enumerate(payload):
                position = sequence + index
                assert position not in observed or observed[position] == value
                observed[position] = value
        assert sorted(observed) == list(
            range(len(observed))
        ), "Unexpected source capture gap"
        reconstructed = bytes(observed[index] for index in range(len(observed)))
        digest = hashlib.sha256(reconstructed).hexdigest()
        assert digest == scenario.get("payload_sha256", scenario.get("banner_sha256"))
        assert any(
            stream.get("sha256") == digest and stream["bytes"] == len(reconstructed)
            for stream in actual["streams"]
        )
        payload_results.append(
            {
                "scenario": scenario["scenario"],
                "bytes": len(reconstructed),
                "sha256": digest,
                "application_and_tshark_match": True,
            }
        )
    report = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "passed": True,
        "source_sha256": actual["source_sha256"],
        "oracle": tool_version,
        "oracle_csv_sha256": hashlib.sha256(raw_csv).hexdigest(),
        "packets_checked": len(expected),
        "connection_partitions_match": True,
        "connections": len(stream_mapping),
        "zero_window_packet_ids": zero_window,
        "reset_packet_ids": resets,
        "ack_elapsed_samples_checked": sample_count,
        "payload_reconstruction": payload_results,
        "captured_bytes": sum(int(row["frame.cap_len"]) for row in expected),
        "wire_bytes": sum(int(row["frame.len"]) for row in expected),
        "scope": "One genuine isolated loopback corpus; no production-network accuracy claim. tshark supplies independent expected values; synthetic mutation tests are separate.",
        "source_hash_format": "SHA-256 of source bytes with CRLF normalized to LF",
        "source_sha256_by_file": {
            name: hashlib.sha256(
                (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
            for name in (
                "core.js",
                "container.js",
                "tcp.js",
                "scripts/analyze.mjs",
                "scripts/verify_capture.py",
            )
        },
    }
    (ROOT / "evidence").mkdir(exist_ok=True)
    (ROOT / "evidence/tshark-reconciliation.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
