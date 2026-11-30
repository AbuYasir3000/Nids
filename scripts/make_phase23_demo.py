"""Generate the labeled Phase 23 deployment fixture from the pinned publisher CSV."""

import argparse
from collections import Counter
import csv
from hashlib import file_digest
import json
from pathlib import Path
from tempfile import TemporaryDirectory


PARENT_SHA256 = "1f779b4f0d78f9225554c4de53b5a2c07912b60dcd136ee4c5c1d0d2496b7cc4"
CAPTURE_SHA256 = "bcc62fb91cc14ce460eedbec53a1eb09d3111de75b6006b7a353384ce3a1192e"
CAPTURE_NAME = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
QUOTAS = {"BENIGN": 3072, "DDoS": 1024}


def _digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def generate(source, destination):
    if _digest(source) != PARENT_SHA256:
        raise ValueError("Use the exact Phase 16 publisher-generated Friday DDoS CSV.")
    if destination.exists():
        raise FileExistsError("Choose a new fixture directory.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temporary:
        staged = Path(temporary) / "demo"
        staged.mkdir()
        capture = staged / CAPTURE_NAME
        counts = Counter()
        options = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}
        with source.open(encoding="utf-8-sig", errors="surrogateescape", newline="") as stream, capture.open("x", **options) as output:
            reader, writer = csv.reader(stream), csv.writer(output)
            header = next(reader)
            fields = [column.strip() for column in header]
            label, protocol, timestamp = (fields.index(key) for key in ("Label", "Protocol", "Timestamp"))
            writer.writerow(header)
            for row in reader:
                if len(row) != len(header) or row[protocol].strip() not in {"6", "17"} or not row[timestamp].strip():
                    continue
                value = row[label].strip()
                if value not in QUOTAS or counts[value] >= QUOTAS[value]:
                    continue
                writer.writerow(row)
                counts[value] += 1
                if counts == QUOTAS:
                    break
        if counts != QUOTAS or _digest(capture) != CAPTURE_SHA256:
            raise ValueError("The generated demo differs from the frozen labeled capture slice.")
        receipt = {
            "filename": CAPTURE_NAME,
            "dataset": "CICIDS2017 publisher-generated Friday afternoon DDoS flows",
            "parent_sha256": PARENT_SHA256, "sha256": CAPTURE_SHA256,
            "rows": sum(counts.values()), "label_counts": dict(counts),
            "selection": "Read publisher CSV in file order. Keep the first 3,072 BENIGN and 1,024 DDoS rows with valid width, TCP or UDP, and a nonempty timestamp. Preserve row order.",
            "purpose": "Deployment and evidence smoke; this quota slice does not estimate population performance.",
        }
        (staged / "labeled-slice.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        staged.rename(destination)
    return destination / CAPTURE_NAME


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        print(generate(args.source, args.destination))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
