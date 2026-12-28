#!/usr/bin/env python3
"""Generate the labeled series corpus used to calibrate internal/anomaly.

Every series is SYNTHETIC and says so in its own "origin" field: the shapes
are modeled on Kubernetes metrics (restart counters, replica availability,
request rate with a daily cycle, rolling-deploy dips), but no value here was
measured on a real cluster. A real series can be added to the same directory
by hand as long as it uses this schema and sets "origin" to where it came
from -- the harness in tests/calibration reads whatever it finds.

Labels are the ground truth the harness measures against: faultWindows are
the index ranges where the series is genuinely abnormal, inclusive. A
detection inside a window is a true positive, one outside any window is a
false positive, and a window with no detection is a false negative.

Deterministic: one seed per series, so regenerating yields byte-identical
files.
"""
import json
import math
import pathlib
import random

OUT = pathlib.Path(__file__).resolve().parents[1] / "tests/calibration/series"
INTERVAL = 60


def series(name, description, values, windows, seed, shape):
    return {
        "name": name,
        "origin": "synthetic",
        "description": description,
        "generator": {"script": "scripts/generate-calibration-corpus.py", "seed": seed, "shape": shape},
        "intervalSeconds": INTERVAL,
        "values": [round(v, 4) for v in values],
        "faultWindows": windows,
    }


def noise(rng, n, mean, sd):
    return [rng.gauss(mean, sd) for _ in range(n)]


def build():
    out = []

    rng = random.Random(1)
    out.append(series(
        "steady-noise", "A steady metric with only measurement noise: every detection is a false positive.",
        noise(rng, 300, 100.0, 2.0), [], 1, "steady"))

    rng = random.Random(2)
    daily = [100 + 30 * math.sin(2 * math.pi * i / 1440 * INTERVAL / 60) + rng.gauss(0, 2) for i in range(300)]
    out.append(series(
        "daily-cycle", "A request-rate shaped daily cycle with no fault: routine variation a baseline must not flag.",
        daily, [], 2, "seasonal"))

    rng = random.Random(3)
    v = noise(rng, 300, 100.0, 2.0)
    for i in range(150, 153):
        v[i] += 60
    out.append(series(
        "single-spike", "One short spike, the shape a sudden error burst produces.",
        v, [{"fromIndex": 150, "toIndex": 152, "kind": "spike"}], 3, "spike"))

    rng = random.Random(4)
    v = noise(rng, 300, 100.0, 2.0)
    windows = []
    for start in (60, 150, 240):
        for i in range(start, start + 3):
            v[i] += 50
        windows.append({"fromIndex": start, "toIndex": start + 2, "kind": "spike"})
    out.append(series(
        "repeated-spikes", "Three separated spikes: recall must not decay after the baseline has seen one.",
        v, windows, 4, "spike"))

    rng = random.Random(5)
    v = noise(rng, 300, 100.0, 2.0)
    for i in range(160, 300):
        v[i] += 12
    out.append(series(
        "sustained-step", "A small step that persists, below any single-step spike threshold: the CUSUM case.",
        v, [{"fromIndex": 160, "toIndex": 299, "kind": "step"}], 5, "step"))

    rng = random.Random(6)
    v = noise(rng, 300, 100.0, 2.0)
    for i in range(150, 300):
        v[i] += (i - 150) * 0.5
    out.append(series(
        "slow-ramp", "A slow ramp, the hardest case: each step is within noise while the level doubles.",
        v, [{"fromIndex": 150, "toIndex": 299, "kind": "ramp"}], 6, "ramp"))

    rng = random.Random(7)
    v = [0.0] * 300
    for i in range(200, 215):
        v[i] = float(i - 199)
    for i in range(215, 300):
        v[i] = 15.0
    out.append(series(
        "restart-burst", "A restart counter: flat at zero, then a burst of restarts that then stops climbing.",
        v, [{"fromIndex": 200, "toIndex": 214, "kind": "step"}], 7, "counter"))

    rng = random.Random(9)
    v = noise(rng, 300, 100.0, 2.0)
    for i in range(150, 190):
        v[i] += 2.5
    out.append(series(
        "sub-spike-drift", "A shift of 1.25 sigma held for 40 observations and then released: no single step reaches the spike threshold, so only the trend check can find it. The series the CUSUM has to justify itself on.",
        v, [{"fromIndex": 150, "toIndex": 189, "kind": "drift"}], 9, "drift"))

    rng = random.Random(8)
    v = noise(rng, 300, 100.0, 1.5)
    for start in (50, 110, 170, 230):
        for i in range(start, start + 4):
            v[i] -= 18
    out.append(series(
        "rolling-deploy-dips", "Periodic availability dips from rolling deployments, all expected: every detection is a false positive.",
        v, [], 8, "seasonal"))

    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for s in build():
        path = OUT / f"{s['name']}.json"
        path.write_text(json.dumps(s, indent=2, sort_keys=True) + "\n")
        print(f"{path.relative_to(OUT.parents[2])}: {len(s['values'])} points, {len(s['faultWindows'])} labeled window(s)")


if __name__ == "__main__":
    main()
