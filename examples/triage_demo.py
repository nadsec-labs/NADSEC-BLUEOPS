"""Demonstrate the difference between a catalog match and a heuristic lead."""
import csv
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
RULE = "Android_TZRat_DEX_markers"


def run_cli(directory, mode, path, *options):
    output = directory / f"{mode}.json"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/triage.py"), "--out",
         str(output), mode, str(path), *options],
        cwd=ROOT, capture_output=True, text=True,
    )
    if result.returncode != 1 or not output.is_file():
        raise RuntimeError(f"{mode}: expected match exit (1), got {result.returncode}: {result.stderr}")
    report = json.loads(output.read_text(encoding="utf-8"))
    if report["status"] != "MATCHES_FOUND" or report["errors"]:
        raise RuntimeError(f"{mode}: expected matches with no collection errors")
    return report


def demo(directory):
    catalog = json.loads((ROOT / "ioc/indicators.json").read_text(encoding="utf-8"))
    indicator = next(i for i in catalog if i["platform"] == "android" and i["type"] == "sha256")
    nonmatch = next(
        candidate for candidate in (f"{i:064x}" for i in range(len(catalog) + 1))
        if not any(item["value"].lower() == candidate for item in catalog)
    )
    csv_path = directory / "fictional-export.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerows([["sha256"], [indicator["value"]], [nonmatch]])
    report = run_cli(directory, "csv", csv_path, "--column", "sha256=sha256")
    if report["rows"] != 2 or [hit["indicator"] for hit in report["matches"]] != [indicator]:
        raise RuntimeError("Unexpected results on synthetic CSV rows")
    print("Catalog: 1 of 2 rows matched; type=sha256")

    fixture = directory / "inert.dex"
    fixture.write_bytes(b"dex\n035\x00tz-admin\x00tz_config\x00tz_keylog.db")
    report = run_cli(directory, "file", fixture)
    if not any(hit.get("rule") == RULE for hit in report["matches"]):
        raise RuntimeError("Expected heuristic did not fire on the inert fixture")
    print(f"Heuristic: {RULE} matched an inert fixture")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="blueops-triage-") as workdir:
        demo(Path(workdir))
