# Architecture and interpretation

## Data path

`File/fetch bytes → SHA-256 → worker → container parser → IP/transport decoder → TCP observations → UI/report`

The main thread retains original bytes for inspection/export. A transferred copy belongs to a disposable worker. A replacement commits only after successful analysis and a matching revision. Cancelling terminates the worker and invalidates pending reads/hashes. Failure leaves the previous capture intact.

`core.js` retains `parsePCAP`. `container.js` adds `parseCapture`, PCAPNG and clock/interface fields. `tcp.js` analyzes decoded packets in **capture record order**. `app.js` uses escaped nodes and source offsets. `run.py` serves an explicit asset list on loopback, with no mutating endpoints.

## Container invariants

Sizes are checked before reads. PCAPNG block lengths must be aligned, in-bounds and match both ends. Byte order applies until the next Section Header Block; interface IDs restart in each section. Declared section lengths must match the next boundary/file end. Options have bounded lengths/counts and an explicit terminator when present; known singleton options reject duplicate/wrong lengths.

Enhanced Packet Blocks retain ticks, exact rational nanoseconds, floored decimal nanoseconds, interface identity and source offsets. Binary clock resolutions may not be whole nanoseconds. Cross-multiplication compares exact times; chart/elapsed values use floating-point milliseconds. Simple Packet Blocks lack timestamps and never participate in timing inference. Cross-interface clocks may not be synchronized; no offsets are estimated.

Cooked/raw headers are translated only to reuse the IP decoder. Offsets are translated back to the **original frame**, and fabricated MAC addresses are removed. Unknown links and obsolete Packet Blocks are not treated as Ethernet. Decryption Secrets Blocks are skipped without extraction. Unknown blocks are counted, not exported.

## TCP observations

Connection keys include section, interface, VLAN and unordered endpoints. An opening SYN after closed/reset state, a changed initial sequence, or an established observation starts a heuristic epoch. Duplicated/midstream captures can remain ambiguous; this is not definitive attribution. Terminal epochs cannot be resurrected by a delayed final ACK; a new opening SYN is required.

SYN/FIN consume sequence space. Sequence values unwrap to the nearest high-water reference modulo 2^32; gaps greater than half the sequence space are ambiguous. Missing wrap epochs are not inferred. Handshake evidence requires the expected acknowledgment and a sequence starting within the SYN/ACK's observed receive window (the expected sequence when zero). It is an observation, not proof that a receiver accepted the segment; missing data may explain a later sequence inside that window. TCP Fast Open/simultaneous-open variants are outside this recognizer. Scaling applies only after both SYNs advertise it and never to SYN windows. SACK-permitted and timestamps are exposed, not used for a full recovery model.

Fully captured data segments are compared byte-for-byte against earlier overlaps. Identical/conflicting content keeps contributing packet IDs. Coverage union counts unique bytes. A gap can later be filled; the original event remains a capture-order observation, not proof of loss/retransmission.

ACK elapsed requires one pending data segment ending at the exact acknowledged logical position, no overlapping ambiguity, complete capture, available clocks and positive delta. A truncated observation's declared interval also invalidates overlapping timing attribution, even though missing bytes cannot be compared. Cumulative ACKs remove prior pending entries. Receiver delay, scheduling, capture vantage and clocks remain in the measurement. The internal `rttSamples` field is shorthand; UI/report descriptions say **capture-to-ACK elapsed**.

Reassembly requires a single contiguous observed interval. Conflicts, truncation and incomplete analysis disable export. A contiguous midstream interval can still omit uncaptured prefixes/suffixes. No application framing, decryption or completeness inference occurs.

## Bounds and validation

Limits: 8 MiB input, 10,000 packets, 50,000 blocks, 64 sections, 1,024 interfaces/options per block, 16 MiB declared frame/snaplen. Overlap scanning/byte comparisons share a 2,000,000-operation budget. Exhaustion disables affected exports and subsequent ACK sampling; completed prior connections can remain valid.

Arrays are bounded, but TCP bookkeeping uses simple scans. Other bounded bookkeeping/DOM work is not charged to the overlap budget. This is not a streaming gigabyte analyzer. Ladder/table pages show 14 packets; hex pages 256 bytes; stream preview 1,024 bytes; evidence panel 100 events while JSON retains all.

TShark independently verifies one actual 989-packet Linux-loopback corpus. Separate synthetic tests introduce malformed/ambiguous cases. Matching this corpus does not establish universal compatibility, precision or performance. Offload can affect checksum observations; TCP/UDP checksum validation is out of scope.

References: [PCAPNG draft06](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.html), a September 2026 **work-in-progress Internet-Draft**, not a final RFC; [libpcap format](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-savefile.manfile.in); [TCP RFC9293](https://www.rfc-editor.org/rfc/rfc9293); [window scaling RFC7323](https://www.rfc-editor.org/rfc/rfc7323); [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html). No specification code was copied.
