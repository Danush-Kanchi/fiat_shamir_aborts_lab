#!/usr/bin/env python3
"""Build the pinned reference, run experiments, and summarize actual observations."""
import argparse
import csv
import hashlib
import json
import platform
import shlex
import statistics
import subprocess
from collections import Counter
from pathlib import Path
import os

ROOT = Path(__file__).resolve().parent
VENDOR = ROOT / "vendor" / "ref"
REVISION = "d35ba3fe5449bee3e6d43e1f296c3ca818bd36be"
SIGN_SHA = "3abd138813b3f803f4f3cbabb706b93e319e19e27b8defa99dd065f8fc416bed"
REASONS = ["reject_z", "reject_lowbits", "reject_ct0", "reject_hint"]
LABELS = ["Response norm", "Low-bit norm", "Public-key correction norm", "Hint weight"]

def instrument():
    """Copy source, inserting counters only at existing branches. Fail closed on a mismatch."""
    raw = (VENDOR / "sign.c").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SIGN_SHA:
        raise RuntimeError("Unexpected upstream sign.c; use the bundled pinned source.")
    code = raw.decode()
    def once(old, new):
        nonlocal code
        if code.count(old) != 1:
            raise RuntimeError(f"Instrumentation anchor changed: {old!r}")
        code = code.replace(old, new, 1)
    once('#include "fips202.h"', '#include "fips202.h"\n#include "stats.h"')
    once('rej:\n', '  lab_stats = (struct lab_counts){0};\nrej:\n  ++lab_stats.attempts;\n')
    for condition, field in zip(
        ["polyvecl_chknorm(&z, GAMMA1 - BETA)", "polyveck_chknorm(&w0, GAMMA2 - BETA)",
         "polyveck_chknorm(&h, GAMMA2)", "n > OMEGA"], REASONS):
        old = f"  if({condition})\n    goto rej;"
        once(old, f"  if({condition}) {{\n    ++lab_stats.{field};\n    goto rej;\n  }}")
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    path = build / "sign_instrumented.c"
    path.write_text(code)
    return path

def summarize(output, args):
    with (output / "functional.csv").open() as f:
        functional = list(csv.DictReader(f))
    with (output / "attempts.csv").open() as f:
        rows = list(csv.DictReader(f))
    counts = [int(r["attempts"]) for r in rows]
    n = len(rows)
    assert n == args.keys * args.signatures_per_key
    assert len(functional) == 4 * args.keys * args.functional_per_key
    for r in rows:
        assert int(r["attempts"]) == 1 + sum(int(r[k]) for k in REASONS)
        assert int(r["verified"]) == 1
    assert all(r["pass"] == "1" for r in functional)
    total = sum(counts)
    rejections = total - n
    histogram = Counter(counts)
    reason_counts = {k: sum(int(r[k]) for r in rows) for k in REASONS}
    assert sum(reason_counts.values()) == rejections
    results = {
        "upstream_revision": REVISION, "parameter_set": "ML-DSA-44 (upstream mode 2)",
        "signing": "randomized; OS randomness; fresh disposable keys; fixed context CS666",
        "keys": args.keys, "signatures_per_key": args.signatures_per_key,
        "functional_trials_per_key": args.functional_per_key,
        "functional_tests": {case: {"passed": sum(r["test"] == case and r["pass"] == "1" for r in functional),
                                    "total": sum(r["test"] == case for r in functional)}
                             for case in sorted({r["test"] for r in functional})},
        "pristine_byte_equivalence_cases": 2 * args.keys,
        "verified_signatures": n, "total_attempts": total, "rejected_attempts": rejections,
        "acceptance_rate": n / total, "rejection_rate": rejections / total,
        "mean_attempts": statistics.mean(counts), "median_attempts": statistics.median(counts),
        "max_attempts": max(counts), "first_attempt_success_rate": histogram[1] / n,
        "rejections_first_failed_check": reason_counts,
        "rejection_share": {k: v / rejections if rejections else 0 for k,v in reason_counts.items()},
        "attempt_histogram": dict(sorted(histogram.items())),
        "per_key_mean_attempts": {str(k): statistics.mean(int(r["attempts"]) for r in rows if int(r["key_id"]) == k)
                                  for k in range(1, args.keys + 1)},
        "platform": platform.platform(), "compiler": subprocess.check_output(shlex.split(args.cc) + ["--version"], text=True).splitlines()[0],
    }
    (output / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
    with (output / "attempt_histogram.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["attempts", "signatures", "fraction"])
        w.writerows((k, v, v/n) for k, v in sorted(histogram.items()))
    with (output / "rejection_breakdown.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["first_failed_check", "count", "fraction_of_rejections", "fraction_of_all_attempts"])
        w.writerows((k, v, v/rejections if rejections else 0, v/total) for k,v in reason_counts.items())
    print(json.dumps({k: v for k, v in results.items() if k not in ("attempt_histogram", "per_key_mean_attempts")}, indent=2))
    return results

def plot(output, s):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("Optional: install matplotlib to generate the PNG figure. CSV and JSON are complete.")
        return
    fig, ax = plt.subplots(1, 2, figsize=(11, 4.4), layout="constrained")
    hist = s["attempt_histogram"]
    # Aggregate sparse tail for readability, preserving the complete histogram in CSV.
    labels = [str(i) for i in range(1, 16)] + ["16+"]
    vals = [hist.get(i, 0) / s["verified_signatures"] * 100 for i in range(1, 16)]
    vals += [sum(v for k,v in hist.items() if k >= 16)/s["verified_signatures"]*100]
    ax[0].bar(labels, vals, color="#265c85")
    ax[0].set(title="Attempts per accepted signature", xlabel="Signing attempts", ylabel="Signatures (%)")
    ax[0].tick_params(axis="x", labelsize=8)
    ax[0].text(.98,.97,f"Mean: {s['mean_attempts']:.2f}", transform=ax[0].transAxes, ha="right", va="top")
    vals = [s["rejection_share"][k]*100 for k in REASONS]
    ax[1].barh(LABELS[::-1], vals[::-1], color="#589787")
    ax[1].set(title="First failed check", xlabel="Share of rejected attempts (%)", xlim=(0, 110))
    for y, v in enumerate(vals[::-1]):
        ax[1].text(v+1,y,f"{v:.2f}%",va="center",fontsize=9)
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
        a.grid(axis="y" if a is ax[0] else "x", alpha=.2)
        a.set_axisbelow(True)
    fig.suptitle(f"ML-DSA-44 reference signing loop · {s['verified_signatures']:,} signatures · {s['keys']} keys")
    fig.savefig(output / "rejection_analysis.png", dpi=200, bbox_inches="tight")
    plt.close(fig)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--keys", type=int, default=10)
    p.add_argument("--signatures-per-key", type=int, default=1000)
    p.add_argument("--functional-per-key", type=int, default=10)
    p.add_argument("--output", type=Path, default=ROOT / "results")
    p.add_argument("--cc", default=os.environ.get("CC", "cc"))
    p.add_argument("--no-plot", action="store_true")
    args = p.parse_args()
    if min(args.keys, args.signatures_per_key, args.functional_per_key) < 1:
        p.error("counts must be positive")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    code = instrument()
    target = ROOT / "build" / "experiment"
    files = ["packing.c", "polyvec.c", "poly.c", "ntt.c", "reduce.c", "rounding.c", "fips202.c",
             "symmetric-shake.c", "randombytes.c"]
    cmd = shlex.split(args.cc) + ["-O2", "-std=gnu11", "-Wall", "-Wextra", "-DDILITHIUM_MODE=2",
          "-I", str(VENDOR), "-I", str(ROOT / "src"),
          str(code), str(ROOT / "src" / "pristine.c"), str(ROOT / "src" / "experiment.c"),
          *[str(VENDOR / f) for f in files], "-o", str(target)]
    subprocess.run(cmd, check=True)
    run = [str(target), str(args.keys), str(args.signatures_per_key), str(args.functional_per_key),
           str(output / "functional.csv"), str(output / "attempts.csv")]
    with (output / "run.log").open("w") as log:
        proc = subprocess.Popen(run, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in proc.stdout:
            print(line, end="")
            log.write(line)
        if proc.wait():
            raise RuntimeError(f"experiment failed; inspect {output / 'run.log'}")
    result = summarize(output, args)
    if not args.no_plot:
        plot(output, result)
    print("Results saved to", output)

if __name__ == "__main__":
    main()
