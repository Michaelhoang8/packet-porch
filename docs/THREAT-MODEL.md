# Threat model

| Boundary | Control | Residual limitation |
| --- | --- | --- |
| Untrusted binary input | File/packet/block/interface/option bounds; checked reads; cancellable worker | CPU/memory overhead remains; not a hardened forensic parser |
| Ambiguous TCP | Byte comparisons, evidence IDs, gap/conflict/truncation flags, export refusal | Missing data and half-space sequence ambiguity cannot be resolved |
| Untrusted strings/payloads | Text nodes; no HTML interpolation; preview control-character replacement | Reports can contain sensitive input metadata |
| Network access | Explicit loopback asset list, Host validation, same-origin CSP | Local processes/extensions are outside this boundary; no local authentication |
| Capture generation | Network-disabled container, own loopback ports, NET_RAW only | Build downloads packages; runtime/kernel are trusted |
| Capture privacy | No upload/API/persistence; explicit local exports | Browser/OS memory is not a secure enclave |
| PCAPNG secrets | Secrets blocks skipped without report extraction | Source files can still contain secrets; don't share private captures |
| Independent oracle | TShark plus separate Python reconstruction and sender hashes | One corpus/tool comparison is not universal proof |

The inspector never executes payloads, replays packets, probes destinations, decrypts traffic or changes host routing/firewalls. The generator sends only public project-owned bytes inside its isolated container. Running the inspector or verifying retained data requires no capture privileges.
