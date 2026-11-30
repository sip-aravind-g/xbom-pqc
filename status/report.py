#!/usr/bin/env python3
"""
Read cbom_image_scan_report.json,
find records with status == "FAILED" / "SUCCESS",
and write only their image values to output.log.
"""

import json
from pathlib import Path

INPUT_FILE = SEARCH_DIR = Path("/Users/<file-location>/cbom_image_scan_report.json")          
OUTPUT_FILE = Path("output.log")
TARGET_STATUS = "FAILED"


def iter_records(data):
    """
    Recursively yield every JSON object in the file,
    including objects nested inside lists or dictionaries.
    """
    if isinstance(data, dict):
        yield data
        for value in data.values():
            yield from iter_records(value)
    elif isinstance(data, list):
        for item in data:
            yield from iter_records(item)


def main():
    if not INPUT_FILE.exists():
        print(f"ERROR: Input file not found: {INPUT_FILE}")
        return

    try:
        with INPUT_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        print(f"ERROR: Could not read or parse {INPUT_FILE}: {exc}")
        return

    image_values = []

    for record in iter_records(data):
        if record.get("status") == TARGET_STATUS:
            image = record.get("image")

            # Include only non-empty image values
            if image:
                image_values.append(str(image))

    with OUTPUT_FILE.open("w", encoding="utf-8") as out:
        for image in image_values:
            out.write(f"{image}\n")

    print(f"Done. {len(image_values)} image value(s) written to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()