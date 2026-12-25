# Runbook

## Inspect and verify

```sh
python run.py --port 8896
npm test
npm run check
python -m unittest discover -s tests -v
docker build -f capture/Dockerfile -t packet-porch-capture:4.6.9 .
python scripts/verify_capture.py
```

Only the preview is long-running; stop it with Ctrl+C. The verifier creates/removes an unprivileged network-disabled TShark container and does **not** regenerate traffic. Temporary CSV/app output goes to ignored `runtime/`; compact evidence goes to `evidence/tshark-reconciliation.json`.

The classic capture has identical content/timestamps to the PCAPNG. Open file can compare them. 

## Recreate traffic deliberately

This **replaces capture/provenance files** with a new run. Packet boundaries, counts, ports and timing depend on kernel/scheduling; generation is not byte-deterministic. Use a separate checkout to preserve published evidence.

```sh
docker run --rm --name packet-porch-capture-run --network none --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges --read-only --mount "type=bind,source=ABSOLUTE_REPOSITORY_PATH,target=/project" packet-porch-capture:4.6.9
```

Replace the path with the checkout. No host network/interfaces, privileged mode, routing or firewall changes are needed. tcpdump readiness precedes scenarios; sender/receiver hashes are checked; SIGINT stops capture; editcap converts the container format. The retained oracle intentionally asserts 989 packets and published hashes. Qualify new inputs explicitly rather than relaxing those checks.

## Browser CI and failures

Playwright 1.58.0 on Ubuntu 24.04 starts its own loopback server, exercises the UI, verifies saved JSON/CSV/binary downloads, checks 390/768/1440px layouts and records WebM. It also checks delayed-read cancellation and an HTML-looking interface name. Artifacts live under `runtime/browser` and upload even on failure.

| Symptom | Action |
| --- | --- |
| Docker unavailable | Start engine; inspector/core/HTTP tests work without it |
| Exact package pin unavailable | Review provenance; don't silently upgrade decoder |
| Source hash mismatch | Restore intended input or qualify a new run |
| Malformed container | Follow parse error; old capture remains loaded |
| Export disabled | Check holes/conflicts/truncation/budget; missing bytes are not synthesized |
| Untimed packet | Simple Packet Blocks lack timestamps by design |
| Different regenerated counts | Kernel behavior varies; retain/reconcile new input separately |
| Bundled capture unavailable | Check asset/CSP allowlist and HTTP test |

No database, credentials or persistent case state exist. Browser captures remain in memory until replacement/navigation; explicit downloads are user-owned files.

## Make slow downloads on purpose

`slow/lab/link.py` needs Linux and root, and runs in a private network namespace with no way out. It carries packets between the two ends of a real TCP connection and can add distance, lose packets or slow the line.

```sh
sudo unshare -n python3 slow/lab/link.py out.pcapng --trip 80 --loss 0.02 --think 0.5 --nap 0.01
node slow/lab/read.mjs out.pcapng
sudo python3 slow/lab/trials.py 40 --seed 7
```
