"""Test the diagnosis against the truth. The truth: fix one problem at a time and see which fix saves the most.

    python3 slow/lab/trials.py 40 --seed 1 --out trials.json

Each trial mixes up to four problems at random strengths and downloads a file through the pretend road. Then it runs
the same download again with each problem taken away. The suspect whose removal saves the most time is guilty.
"""

import argparse
import json
import random
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIX = {"sender": {"think": 0}, "road": {"trip": 2, "rate": 0}, "lost": {"loss": 0}, "reader": {"nap": 0}}


def run(settings, path):
    args = [str(x) for k, v in settings.items() for x in (f"--{k}", v)]
    out = subprocess.run(["unshare", "-n", sys.executable, str(HERE / "link.py"), str(path), *args], capture_output=True, text=True, timeout=120, check=True)
    return json.loads(out.stdout)


def mix(rng, bumpy=False):
    if bumpy:  # a short, badly broken road, where lost packets do most of the damage
        return {"trip": rng.choice([5, 10, 20, 30]), "loss": round(rng.uniform(0.08, 0.2), 3), "rate": 0, "think": rng.choice([0, 0, round(rng.uniform(0.02, 0.15), 3)]), "nap": rng.choice([0, 0, round(rng.uniform(0.002, 0.01), 4)]), "size": rng.choice([100_000, 150_000, 250_000]), "seed": rng.randrange(10**6)}
    s = {"trip": rng.choice([5, 10, 20, 40, 80, 150]), "loss": 0, "rate": 0, "think": 0, "nap": 0, "size": rng.choice([100_000, 250_000, 400_000]), "seed": rng.randrange(10**6)}
    for k in rng.sample(["loss", "rate", "think", "nap"], rng.choice([1, 2, 2, 3])):
        s[k] = {"loss": lambda: round(rng.uniform(0.01, 0.06), 3), "rate": lambda: round(rng.uniform(1.5e6, 2e7)), "think": lambda: round(rng.uniform(0.05, 1.2), 3), "nap": lambda: round(rng.uniform(0.004, 0.06), 4)}[k]()
    return s


def trial(job):
    n, s, folder = job
    path = folder / f"{n:03d}.pcapng"
    took = run(s, path)["took"]
    saved = {}
    for who, change in FIX.items():
        fixed = {**s, **change}
        # Luck decides which packets get lost, so take the middle of three tries.
        times = sorted(run({**fixed, "seed": s["seed"] + i}, folder / f"{n:03d}-{who}.pcapng")["took"] for i in range(3 if s["loss"] else 1)) if fixed != s else [took]
        saved[who] = round(took - times[len(times) // 2], 4)
    out = subprocess.run(["node", str(HERE / "read.mjs"), str(path)], capture_output=True, text=True, check=True)
    return {"n": n, "settings": s, "took": took, "saved": saved, "said": json.loads(out.stdout.splitlines()[0])}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("count", type=int)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--out", default="trials.json")
    p.add_argument("--bumpy", action="store_true", help="a short road that loses 8 to 20 percent of the packets")
    p.add_argument("--need", type=float, default=0, help="fail below this share right")
    p.add_argument("--keep", help="folder to keep the captures in")
    a = p.parse_args()
    rng = random.Random(a.seed)
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(6) as pool:
        if a.keep:
            folder = a.keep
            Path(folder).mkdir(parents=True, exist_ok=True)
        rows = list(pool.map(trial, [(i, mix(rng, a.bumpy), Path(folder)) for i in range(a.count)]))
    Path(a.out).write_text("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n")
    clear, right, _ = score(rows)
    if right < a.need * clear:
        sys.exit(f"only {right} of {clear} right")


def score(rows):
    clear = right = close = 0
    for r in rows:
        first, second = sorted(r["saved"], key=lambda k: -r["saved"][k])[:2]
        # A tie has no guilty party: skip it unless the best fix clearly beats the next.
        if r["saved"][first] < 1.25 * max(r["saved"][second], 0) or r["saved"][first] < 0.05 * r["took"]:
            close += 1
            continue
        clear += 1
        right += r["said"]["worst"] == first
        if r["said"]["worst"] != first:
            print("missed", r["n"], first, "said", {k: r["said"][k] for k in FIX}, "saved", r["saved"], {k: v for k, v in r["settings"].items() if v})
    print(json.dumps({"trials": len(rows), "too close to call": close, "clear": clear, "right": right}))
    return clear, right, close


if __name__ == "__main__":
    main()
