# Packet Porch

An offline Ethernet PCAP inspector with bounded binary parsing, IPv4/IPv6 transport metadata, bidirectional conversation summaries, diagnostic filters, a byte inspector, and portable CSV/JSON reports.

![Capture workbench](docs/workbench.png)

## Interface

A compact packet table sits above decoded fields and the hex/ASCII view. Protocol tints distinguish packet types, and the selected row stays highlighted. Click a row or its Inspect button to inspect it. Capture details contains arrival activity, conversations, and the metadata export; applying a conversation filter returns to the packet list.

## Run

Python 3.10+, no dependencies or build step:

```sh
python run.py
```

Open http://127.0.0.1:8000. Parsing runs in a browser worker. The loopback server serves only six static assets; it does not receive captures or sniff any interface.

## Inspect a capture

- Open a classic PCAP, or use the included [synthetic sample](docs/sample.pcap). The sample includes TCP exchange metadata, one repeated data sequence range, IPv4/IPv6 UDP, a VLAN, an IPv4 fragment, a truncated TCP capture, and ICMP. It uses documentation-only IP addresses and synthetic payload bytes.
- Filter by protocol, endpoint/port text, decoder diagnostics, or a conversation. The packet table pages through 50 rows at a time without dropping records.
- Inspect a packet's exact timestamp, endpoints, flags, sequence/ACK values, VLANs, declared payload size, and the first 128 captured bytes in hex/ASCII.
- View the whole capture's byte activity and bidirectional conversations. The conversation table shows the top 100 by packet count; metadata JSON retains all.
- Export every filtered packet to CSV, or the complete metadata report to JSON. JSON excludes raw bytes; keep the PCAP for the source evidence.
- Cancel an in-progress parse. Invalid or cancelled replacements preserve the previously loaded capture.

## Supported format and limits

Classic **PCAP 2.4**, plain Ethernet **LINKTYPE 1**, both byte orders, and microsecond/nanosecond timestamps are supported. Files are capped at 8 MB and 10,000 packets; snaplen and original frame length are capped at 16 MB. PCAPNG, other link types, extended link-type/FCS flags, and older PCAP variants are rejected with an explanation.

Record timestamps are retained as exact decimal nanosecond strings using BigInt arithmetic. Relative times and activity-chart positions use floating-point milliseconds. Capture order remains unchanged; the summary counts backward timestamp transitions and uses the earliest/latest timestamps for duration.

Container errors such as invalid magic, impossible lengths, invalid timestamp fractions, or truncated record bodies reject the capture. Malformed or truncated **packet headers** produce per-packet diagnostics while preserving the remaining records.

## Decoding and interpretation

- Ethernet source/destination MACs and up to four 802.1Q/802.1ad VLAN tags.
- IPv4 header length, total length, addresses, TTL, fragment flags/offset, and header checksum. Ethernet padding cannot be mistaken for IP transport data.
- IPv6 addresses and hop limit, plus bounded traversal of hop-by-hop, routing, destination, fragment, and AH headers (maximum eight extensions). This traversal does not interpret every option's semantics. ESP is identified but not decrypted; jumbograms are unsupported.
- TCP ports, 32-bit sequence/ACK values, eight common flags, window, and declared payload length; UDP ports/length; ICMP/ICMPv6 type/code. ARP is identified by EtherType without decoding its body.
- Fragmented datagrams are not reassembled and do not receive fabricated transport ports. Atomic IPv6 fragment headers can continue to transport decoding.

Conversations group by protocol and unordered endpoint pair. When transport ports are unavailable, IP-only records form a separate pair; this is not a complete five-tuple reconstruction. VLAN identity is not included in the conversation key. Transport checksums, application protocols, TCP stream reconstruction, retransmission recovery, packet loss, and round-trip latency are not inferred.

The repeated-range diagnostic flags a later fully captured TCP data segment with the same direction, sequence number, and declared payload length. It excludes ACK-only and truncated data. It does not compare payloads, track sequence epochs/wraparound, or establish retransmission: repeated capture observations and connection reuse can produce the same signal. IPv4 checksum diagnostics also require context because capture offload can affect observed checksums.

## Architecture and verification

`core.js` contains the independent binary parser and aggregations. `demo.js` generates deterministic valid container records and synthetic network headers, with intentionally diagnostic cases. The worker isolates parsing; the UI keeps the original byte buffer for inspection and uses revision checks to reject stale file reads/results.

Node.js 22+ is needed for development checks:

```sh
npm test
npm run check
python -m unittest discover -s tests -p "test_*.py"
```

12 JavaScript tests cover all four PCAP format variants, exact timestamps, TCP fields, bidirectional aggregation, timestamp disorder, IPv6 extensions/fragments, VLANs, transport read boundaries, repeated-range exclusions, a known checksum vector, corrupt metadata, packet limits, empty/sliced buffers, 300 malformed frames, immutability, and CSV output. A Python integration test checks static assets, HEAD, Host validation, and rejection of source/config paths. CI runs Linux and Windows checks.

Browser validation covers diagnostic and conversation filters, truncated-header inspection, sample PCAP download/reload, and reports. An independent Python struct parser verified all 13 downloaded records, exact timestamps, 684 captured/704 reported wire bytes, IPv4 checksums, and filtered CSV packet IDs 5/11/12.

## Format references

- [libpcap savefile specification](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-savefile.manfile.in)
- [RFC 791: IPv4](https://www.rfc-editor.org/rfc/rfc791)
- [RFC 8200: IPv6](https://www.rfc-editor.org/rfc/rfc8200)
