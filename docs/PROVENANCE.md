# Provenance

## Original traffic

`captures/local-tcp.pcap` and `.pcapng` contain actual TCP exchanges created by `capture/local_capture.py` on 2026-11-29. Only isolated container loopback ports 42101–42103 were captured. Docker had no external network and only NET_RAW capability. Public project-owned payloads, hashes and one deliberate reset are included; no private/external dataset or unrelated host traffic. Original code/traffic are MIT licensed.

[Capture provenance](../captures/provenance.json) records exact bytes, hashes, commands, scenario parameters, software/kernel versions and installed packages. tcpdump reported 989 packets and zero kernel drops. Its 1978 received-by-filter count reflects Linux-loopback accounting, not a second dataset.

PCAP: 552,365 bytes, SHA-256 `f59d2d8009ada701ea5b8ef812beb18eb0b3b7045ea6bd30494c314a0d9f1150`. editcap-converted PCAPNG: 570,240 bytes, SHA-256 `9d4bbd89e3f84b0909196d8405146a2e626c9aff190c06806e40c05d6d70297f`. Tests check equivalent content/timestamps.

## Tools

The Dockerfile pins official Python base bytes by digest, tcpdump 4.99.6-r1 and TShark 4.6.9-r0. Base: Python 3.13.18/Alpine 3.24.4. Recorded image configuration digest: `sha256:f07c33b94af0665705fdf44f61e4bbeccf8955c8a4bdb81ce4f6277359419741`. Direct dependencies/base bytes are pinned; transitive packages are recorded, not fully locked. Upstream may remove old package versions. Builds need downloads; oracle/capture runtime has no network.

[TShark/editcap](https://www.wireshark.org/docs/man-pages/tshark.html) retain upstream GPL terms; tcpdump/libpcap their BSD terms. No binaries or specification text are vendored. The [PCAPNG draft06](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.html), verified 2026-11-29, is a work-in-progress Internet-Draft. No specification code was copied.

[Independent reconciliation](../evidence/tshark-reconciliation.json) binds exact input and canonical-LF source hashes. Expected values come from TShark plus independent Python reconstruction, not app helpers. Malformed/overlap/wrap test fixtures are synthetic and separate from genuine source traffic.

## Visual evidence

`docs/screenshots/*.jpg` are parent-agent CUA captures of the running app, with view descriptions/dimensions/hashes recorded after capture. They are not mockups. CI separately produces actual screenshots and WebM as workflow artifacts; local execution of that automation is not claimed. `docs/workbench.png` is the retained historical interface.

No paid service, employer contact, employer source code or private traffic was used. [Job source](job-source.json) narrowly maps a real public posting to demonstrated work.

The six current JPEGs were recaptured after the dark typography pass, with locally served Sora and Roboto Mono loaded. The earlier actual payload/report downloads remain retained and independently reconciled; they are not described as new downloads from this recapture. [Separated browser observations](../evidence/browser-review.json). Font binaries and original SIL OFL texts retain exact upstream bytes, source URLs and SHA-256 values in [the font manifest](../assets/fonts/sources.json).
