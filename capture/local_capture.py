"""Capture only this script's TCP flows in a network-none Linux container.

No host interface, credential, external address or third-party traffic is used.
Run through the documented Docker command; the container needs NET_RAW only.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import signal
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("/project")
OUTPUT = ROOT / "captures"
PORTS = {"exchange": 42101, "backpressure": 42102, "reset": 42103}


def listener(port, receive_buffer=None):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if receive_buffer:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive_buffer)
    server.bind(("127.0.0.1", port))
    server.listen(1)
    server.settimeout(10)
    return server


def exercise(name):
    payload = (
        b"Packet Porch controlled local capture. Public demonstration bytes.\n" * 4096
    )
    if name == "exchange":
        payload = payload[:196608]
    port = PORTS[name]
    received = bytearray()
    errors = []
    server = listener(port, 1024 if name == "backpressure" else None)

    def consume():
        try:
            with server:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(10)
                    if name == "reset":
                        connection.sendall(b"Controlled reset fixture\n")
                        time.sleep(0.08)
                        connection.setsockopt(
                            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                        )
                        return
                    if name == "backpressure":
                        time.sleep(0.8)
                    while chunk := connection.recv(
                        1024 if name == "backpressure" else 65536
                    ):
                        received.extend(chunk)
                        if name == "backpressure":
                            time.sleep(0.001)
                    connection.sendall(
                        hashlib.sha256(received).hexdigest().encode() + b"\n"
                    )
        except Exception as error:
            errors.append(repr(error))

    thread = threading.Thread(target=consume)
    thread.start()
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
        if name == "reset":
            response = client.recv(1024)
            reset_observed = False
            try:
                while client.recv(1024):
                    pass
            except ConnectionResetError:
                reset_observed = True
            assert reset_observed
            result = {
                "scenario": name,
                "port": port,
                "reset_observed_by_client": True,
                "banner_sha256": hashlib.sha256(response).hexdigest(),
            }
        else:
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            response = bytearray()
            while chunk := client.recv(1024):
                response.extend(chunk)
            expected = hashlib.sha256(payload).hexdigest()
            assert response.decode().strip() == expected
            result = {
                "scenario": name,
                "port": port,
                "payload_bytes": len(payload),
                "payload_sha256": expected,
                "receiver_verified": True,
                "receive_buffer_requested": 1024 if name == "backpressure" else None,
                "server_initial_read_delay_seconds": (
                    0.8 if name == "backpressure" else 0
                ),
            }
    thread.join(timeout=12)
    assert not thread.is_alive() and not errors, errors
    result["elapsed_seconds"] = time.monotonic() - started
    return result


def main():
    assert os.name == "posix", "Capture runner is intended for its Linux container."
    OUTPUT.mkdir(exist_ok=True)
    raw = OUTPUT / "local-tcp.pcap"
    target = OUTPUT / "local-tcp.pcapng"
    log = OUTPUT / "capture-stderr.txt"
    with log.open("wb") as stderr:
        capture = subprocess.Popen(
            [
                "tcpdump",
                "-i",
                "lo",
                "-p",
                "-U",
                "--immediate-mode",
                "-s",
                "262144",
                "-w",
                str(raw),
                "tcp and portrange 42101-42103",
            ],
            stdout=subprocess.DEVNULL,
            stderr=stderr,
        )
    scenarios = []
    try:
        for _ in range(100):
            if capture.poll() is not None:
                raise RuntimeError(log.read_text())
            if "listening on" in log.read_text():
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Capture did not become ready.")
        for name in PORTS:
            scenarios.append(exercise(name))
            time.sleep(0.15)
        time.sleep(1.2)
    finally:
        capture.send_signal(signal.SIGINT)
        capture.wait(timeout=10)
    assert capture.returncode == 0, log.read_text()
    subprocess.run(["editcap", "-F", "pcapng", str(raw), str(target)], check=True)
    versions = {
        tool: subprocess.check_output([tool, "--version"], text=True).splitlines()[0]
        for tool in ("tcpdump", "tshark", "editcap")
    }
    installed = []
    for entry in Path("/lib/apk/db/installed").read_text().split("\n\n"):
        fields = dict(line.split(":", 1) for line in entry.splitlines() if ":" in line)
        if "P" in fields and "V" in fields:
            installed.append(fields["P"] + "-" + fields["V"])
    report = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Actual controlled Linux loopback TCP; Docker --network none; only ports42101-42103",
        "python": platform.python_version(),
        "kernel": platform.release(),
        "tools": versions,
        "installed_packages": installed,
        "capture_command": [
            "tcpdump",
            "-i",
            "lo",
            "-p",
            "-U",
            "--immediate-mode",
            "-s",
            "262144",
            "-w",
            "captures/local-tcp.pcap",
            "tcp and portrange 42101-42103",
        ],
        "conversion": [
            "editcap",
            "-F",
            "pcapng",
            "captures/local-tcp.pcap",
            "captures/local-tcp.pcapng",
        ],
        "scenarios": scenarios,
        "files": {
            path.name: {
                "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
            for path in (raw, target, log)
        },
        "license": "Original locally generated traffic and payloads, released with this repository under MIT. No external network data.",
    }
    (OUTPUT / "provenance.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"files": report["files"], "scenarios": scenarios}, indent=2))


if __name__ == "__main__":
    main()
