"""Recalculate the capstone comparison from de-identified measurement windows."""
import csv
import itertools
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parent
MODES = ("off", "low", "on", "new")
TASKS = ("build_per_s", "search_per_s", "backup_per_s", "db_per_s")


def read(name):
    with (ROOT / name).open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def flip(differences):
    """Two-sided exact paired sign-flip reference distribution."""
    target = abs(sum(differences))
    signs = itertools.product((1, -1), repeat=len(differences))
    count = sum(abs(sum(s * x for s, x in zip(order, differences))) >= target - 1e-9 for order in signs)
    return count / 2 ** len(differences)


def main():
    windows = read("windows.csv")
    rates = read("paired.csv")
    assert len(rates) == 40
    results = {}
    for row in rates:
        arm, block, number = row["mode"], row["block"], int(row["round"])
        key = arm, number
        assert key not in results
        work = [r for r in rates if r["mode"] == "off" and r["block"] == block]
        assert len(work) == 5
        baseline = {task: mean(float(r[task]) for r in work) for task in TASKS}
        kept = 100 * mean(float(row[t]) / baseline[t] for t in TASKS if baseline[t])
        group = [w for w in windows if w["arm"] == arm and int(w["round"]) == number
                 and w["within_segment"] == "1" and 0.99 <= float(w["duration_s"]) <= 5]
        due = 60 * sum(float(w["duration_s"]) for w in group)
        met = sum(int(w["frames"]) - int(w["late"]) for w in group)
        results[key] = (max(0, 100 * (1 - met / due)), float(row["mem_median_ms"]), kept)

    print("mode      missed    memory    work retained")
    expected = [(48.0, 34.2, 100), (47.6, 47.1, 95), (13.0, 18.8, 25), (3.7, 3.4, 45)]
    for arm, reference in zip(MODES, expected):
        missed, mem, retained = zip(*(results[arm, i] for i in range(1, 11)))
        values = round(mean(missed), 1), round(median(mem), 1), round(mean(retained))
        assert values == reference, (arm, values)
        print(f"{arm:<8} {values[0]:5.1f}%    {values[1]:4.1f} ms   {values[2]:3d}%")
    for other in ("on", "off"):
        for k, label in enumerate(("missed", "memory", "retained")):
            delta = [results["new", i][k] - results[other, i][k] for i in range(1, 11)]
            better = sum(x > 0 if k == 2 else x < 0 for x in delta)
            print(f"new - {other}: {label} mean difference {mean(delta):+.2f}, "
                  f"better {better}/10, two-sided p={flip(delta):.4f}")


if __name__ == "__main__":
    main()
