# Packet Porch: whose fault is it slow?

Something took ages to load. Was it the server, the distance, a bad connection, or your own computer? This watches a recording of the network traffic and tells you who to blame.

![Boxes drive from a sender's garage to a pink house. The porch fills up with boxes, the sender has to stop, and the reader gets the blame](docs/slow.webp)

Open [`slow/index.html`](slow/index.html) in a browser. Watch five slow downloads and make your guess before it gives the answer. Then drop in a recording of your own from Wireshark or tcpdump. The file never leaves your computer.

There are four suspects:

- **The sender** took too long to answer.
- **The road** is too far or too narrow.
- **The potholes** swallowed packets, so they had to be sent again.
- **The reader** couldn't take the data in fast enough. Its porch filled up, and the sender had to stop.

## How it works

It starts at the last packet and walks backwards, asking what each one was waiting for. A packet waits for the reply that let it be sent, that reply waits for the packet before it, and so on back to the start. Each wait belongs to one suspect. Time that didn't hold anything up isn't blamed on anyone. The code is in [`slow/diagnose.js`](slow/diagnose.js).

## Is it right?

I made slow downloads on purpose and checked. Linux did the real talking, and [a small program](slow/lab/link.py) played the road between the two ends: it added distance, lost packets or slowed the line. To find the true culprit, I ran each download again with one problem removed at a time. Whichever fix saved the most time was guilty.

| | Right | Too close to call |
|---|---|---|
| 100 new downloads with mixed problems | **89 of 92** | 8 |
| 100 new downloads on wrecked lines that lose 8 to 20% | **52 of 68** | 32 |

On wrecked lines, luck changes the outcome from one run to the next, so the true culprit is fuzzy too. Every push to this repo also [makes 30 new downloads](.github/workflows/test.yml) and checks the answers.

## Look inside every packet

![Packet viewer showing a conversation between two computers, with the moment the receiver ran out of room marked](docs/viewer.png)

The other half of this project opens a recording and shows each packet, down to its bytes. It points out things worth a look, like a full receiver, a hang-up or missing data. It can also put a file back together from its pieces.

```sh
python run.py
```

Then open <http://127.0.0.1:8000>. You need Python 3.10 or newer, with nothing to install.

The example is 989 real packets. [TShark](evidence/tshark-reconciliation.json), the tool behind Wireshark, reads the same file in the tests and agrees on every one.

## Run the checks

```sh
npm test
npm run check
python -m unittest discover -s tests -v
python -m slow.build                              # rebuild the page
sudo python3 slow/lab/trials.py 40 --seed 7       # new slow downloads, Linux only
```

<details>
<summary>Good to know</summary>

- It can't tell a long road from a narrow one. Both count as the road.
- It doesn't know why a server is slow, only that it was.
- Start recording before the download starts. The opening handshake shows how far away the other side is.
- Files can be up to 8 MB or 10,000 packets. It reads `.pcap` and `.pcapng`.
- It doesn't decrypt anything, and it can't record traffic itself.
- The local server only answers requests from your own computer.

More detail: [how the viewer is built](docs/ARCHITECTURE.md), [running and recording](docs/RUNBOOK.md), [security notes](docs/THREAT-MODEL.md).

</details>

[MIT licensed](LICENSE). Typefaces: DynaPuff, Figtree and Roboto Mono (SIL Open Font License).
