# Interview walkthrough

“I rebuilt a packet inspector around evidence traceable to exact bytes. PCAPNG support handles several interfaces and different clock resolutions. TCP analysis distinguishes identical overlaps from conflicting data and avoids calling every overlap a retransmission. I generated real traffic in a container with no external network, then compared the output against Wireshark's command-line decoder.”

## Two-minute demonstration

1. Open the bundled capture: 989 actual kernel TCP packets, three conversations, generated public payloads.
2. Select connection two and zero window at packet 25. The receiver delayed reads with a small buffer. This is flow control, not proof of loss.
3. In connection one, select Observed bytes, direction 1. The 196,608 exported bytes match the sender hash. This proves an observed interval, not completeness of arbitrary application transactions.
4. Select connection three's reset at packet 989, then show the deliberate local reset scenario.
5. Show the independent reconciliation: all 989 packet fields and 485 ACK elapsed samples agree. Show a conflicting-overlap test refusing export.

## Decisions to explain

**Why not label retransmissions?** Duplicate capture observations can also repeat sequence bytes. I report identical/conflicting overlaps with packet IDs; deciding why they happened needs more context.

**Why rational clocks?** PCAPNG binary fractions can fall between integer nanoseconds. Exact numerator/denominator comparisons preserve ordering; display values are floats.

**How independent is verification?** TShark supplies expected packet values. Separate Python reconstructs sequence-byte maps from its payload fields and compares sender hashes. Neither imports the app parser. Synthetic tests cover additional cases.

**What did review find?** A truncated repeated segment could leave an earlier timing sample falsely unambiguous; I now invalidate it using the declared sequence interval. Review also caught a reset epoch that a late ACK could reopen. A proposed exact final-ACK sequence check was too strict, so the observation instead uses the advertised receive window and avoids receiver-acceptance claims. Focused regressions preserve these boundaries.

**How is work bounded?** Explicit input/container limits, a disposable worker and finite overlap budget. Exhaustion disables affected exports. Other bookkeeping is still simple bounded scanning, not a high-throughput packet-processing engine.

**Next improvement?** An interval index and more separately qualified IPv6/offload/multi-interface corpora, with provenance and independent expected outcomes before widening claims.

## Honest scope

This is not a VPN/WireGuard/NAT implementation or production customer-network experience. Timing is not pure RTT. It does not demonstrate all languages/platforms in the reference posting. The original capture is real controlled traffic; mutations are synthetic tests. Describe the code, decisions and evidence you have reviewed and can explain without misrepresenting authorship assistance or employment history.
