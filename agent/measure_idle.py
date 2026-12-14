"""Measure idle CPU power (same CodeCarbon setup as run_batch.py) and append readings to a CSV.

Usage: python -I agent/measure_idle.py --seconds 120 --repeats 3 --out artifacts/idle_after.csv
"""
import argparse, csv, datetime, time, warnings
from pathlib import Path
from codecarbon import OfflineEmissionsTracker

warnings.filterwarnings("ignore")
ap = argparse.ArgumentParser()
ap.add_argument("--seconds", type=int, default=120)
ap.add_argument("--repeats", type=int, default=3)
ap.add_argument("--out", required=True)
a = ap.parse_args()
out = Path(a.out)
new = not out.exists()
with out.open("a", newline="") as f:
    w = csv.writer(f)
    if new:
        w.writerow(["timestamp", "seconds", "idle_cpu_W"])
    for _ in range(a.repeats):
        t = OfflineEmissionsTracker(country_iso_code="IRL", tracking_mode="machine", measure_power_secs=1,
                                    save_to_file=False, log_level="error")
        t.start(); time.sleep(a.seconds); t.stop()
        d = t.final_emissions_data
        watts = round(d.cpu_energy * 3.6e6 / d.duration, 2)
        w.writerow([datetime.datetime.now().isoformat(timespec="seconds"), a.seconds, watts]); f.flush()
        print(f"idle CPU power: {watts} W over {a.seconds} s", flush=True)
