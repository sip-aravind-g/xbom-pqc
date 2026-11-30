#!/usr/bin/env python3
"""
Production-ready CBOM cryptographic asset inventory extractor.

Reads every .json file under /temp, identifies all cryptographic-asset
components, extracts algorithmProperties (primitive, variant, cryptoFunctions),
preserves the exact raw bom-ref, and writes a severity-colored XLSX inventory.

Severity colors:
    critical -> red
    high     -> orange
    medium   -> light blue
    safe     -> light green

Output:
    /temp/Cryptographic_Asset_Inventory.xlsx

Requires:
    pip install openpyxl
"""

import json
import logging
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

# Configuration # ---------------------------------------------------------------------------

SCAN_ROOT = Path("/Users/<file path>")
OUTPUT_XLSX = Path("/Users/<file path>/PQC-Assessment-Cryptographic-Assets.xlsx")

# CBOM_FILE_PATTERNS = ("*cbom*.json", "*CBOM*.json")
# CBOM_FILE_PATTERNS = ("*.json")

# Read every .json file under /temp, regardless of filename.
JSON_FILE_PATTERN = "*.json"

TARGET_TYPE = "cryptographic-asset"

HEADERS = [
    "Variant",
    "Name",
    "BOM Ref",
    "Primitive",
    "Crypto Functions",
    "Asset Type",
    "Classical Security Level",
    "NIST Quantum Security Level",
    "Description",
    "Severity",
    "Confidence",
    "Remediation Effort",
    "Detection Method",
    "Recommended Replacement",
    "Evidence File",
    "Evidence Line",
    "Evidence Offset",
    "Evidence Symbol",
    "Additional Context",
    "Source JSON File",
    "Source Repository / Project",
    "Full Crypto Properties",
]

# Excel colors use ARGB hex values.
SEVERITY_COLORS = {
    "critical": "FFFFC7CE",  # Red
    "high": "FFFFD966",      # Orange
    "medium": "FFBDD7EE",    # Light blue
    "safe": "FFC6EFCE",      # Light green
}

DEFAULT_ROW_COLOR = "FFFFFFFF"  # White

# Logging # ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
)
log = logging.getLogger("cbom-crypto-asset-inventory")

# Helpers # ---------------------------------------------------------------------------

def safe_get(mapping, *keys, default=None):
    """Safely retrieve nested values from dictionaries and lists."""
    current = mapping

    for key in keys:
        if isinstance(current, dict):
            current = current.get(key, default)
        elif isinstance(current, list):
            try:
                current = current[int(key)]
            except (ValueError, TypeError, IndexError):
                return default
        else:
            return default

        if current is default:
            return default

    return current


def property_value(component: dict, property_name: str) -> str:
    """Return the value of a named component property, if present."""
    for prop in component.get("properties", []) or []:
        if prop.get("name") == property_name:
            return str(prop.get("value", ""))

    return ""


def flatten_crypto_properties(crypto_properties: dict) -> str:
    """Convert the complete cryptoProperties object into readable text."""
    if not isinstance(crypto_properties, dict):
        return ""

    flattened = []

    def walk(value, prefix=""):
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{prefix}.{key}" if prefix else key)
        elif isinstance(value, list):
            for item in value:
                walk(item, prefix)
        else:
            if value not in (None, ""):
                flattened.append(f"{prefix}={value}")

    walk(crypto_properties)
    return " | ".join(flattened)


def extract_project_name(json_document: dict, json_path: Path) -> str:
    """Best-effort extraction of repository, project, or module identity."""
    metadata_component = safe_get(
        json_document,
        "metadata",
        "component",
        default={},
    ) or {}

    for key in ("name", "bom-ref", "version"):
        value = metadata_component.get(key)
        if value:
            return str(value)

    return json_path.stem


def iter_components(node):
    """
    Recursively yield every CBOM cryptographic-asset object.

    This handles assets located in components[], nested module structures,
    dependency-related CBOM structures, and other valid CBOMkit layouts.
    """
    if isinstance(node, dict):
        if node.get("type") == TARGET_TYPE:
            yield node

        for value in node.values():
            yield from iter_components(value)

    elif isinstance(node, list):
        for item in node:
            yield from iter_components(item)


def first_evidence(component: dict) -> dict:
    """Return the first evidence occurrence, if available."""
    occurrences = safe_get(
        component,
        "evidence",
        "occurrences",
        default=[],
    ) or []

    return occurrences[0] if occurrences else {}


def get_row_color(severity: str) -> str:
    """Return the Excel fill color for a severity value."""
    return SEVERITY_COLORS.get(
        severity.strip().lower(),
        DEFAULT_ROW_COLOR,
    )


# Extraction # ---------------------------------------------------------------------------

def extract_unique_cryptographic_assets() -> list[dict]:
    """
    Scan every .json file under /temp, identify cryptographic-asset components,
    and retain one row per unique raw bom-ref.
    """
    unique_assets = {}
    files_seen = 0
    files_with_errors = 0
    matches_before_dedup = 0

    if not SCAN_ROOT.exists():
        raise FileNotFoundError(
            f"Scan root does not exist or is not accessible: {SCAN_ROOT}"
        )

    json_files = sorted(
        SCAN_ROOT.rglob(JSON_FILE_PATTERN),
        key=lambda path: str(path),
    )

    if not json_files:
        log.warning("No .json files found under %s", SCAN_ROOT)

    for json_path in json_files:
        try:
            with json_path.open("r", encoding="utf-8") as handle:
                json_document = json.load(handle)
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            files_with_errors += 1
            log.warning("Unable to parse %s: %s", json_path, exc)
            continue

        files_seen += 1
        project_name = extract_project_name(json_document, json_path)

        for component in iter_components(json_document):
            crypto_properties = component.get("cryptoProperties") or {}
            algorithm_properties = (
                crypto_properties.get("algorithmProperties") or {}
            )

            bom_ref = component.get("bom-ref")

            if not bom_ref:
                log.warning(
                    "Cryptographic asset without bom-ref in %s; skipping",
                    json_path,
                )
                continue

            matches_before_dedup += 1

            # Preserve the exact raw bom-ref exactly as written in the JSON.
            dedup_key = bom_ref

            if dedup_key in unique_assets:
                continue

            evidence = first_evidence(component)
            crypto_functions = algorithm_properties.get("cryptoFunctions") or []
            severity = property_value(component, "pqaudit:severity")

            unique_assets[dedup_key] = {
                # Requested algorithmProperties fields
                "Variant": algorithm_properties.get("variant", ""),
                "Primitive": algorithm_properties.get("primitive", ""),
                "Crypto Functions": ", ".join(map(str, crypto_functions)),

                # Asset identity and classification
                "Name": component.get("name", ""),
                "BOM Ref": bom_ref,
                "Asset Type": crypto_properties.get("assetType", ""),
                "Classical Security Level": crypto_properties.get(
                    "classicalSecurityLevel", ""
                ),
                "NIST Quantum Security Level": crypto_properties.get(
                    "nistQuantumSecurityLevel", ""
                ),
                "Description": component.get("description", ""),

                # pqaudit enrichment fields
                "Severity": severity,
                "Confidence": property_value(component, "pqaudit:confidence"),
                "Remediation Effort": property_value(
                    component, "pqaudit:effort"
                ),
                "Detection Method": property_value(
                    component, "pqaudit:detectionMethod"
                ),
                "Recommended Replacement": property_value(
                    component, "pqaudit:replacement"
                ),

                # Source-code evidence
                "Evidence File": evidence.get("location", ""),
                "Evidence Line": evidence.get("line", ""),
                "Evidence Offset": evidence.get("offset", ""),
                "Evidence Symbol": evidence.get("symbol", ""),
                "Additional Context": evidence.get("additionalContext", ""),

                # Traceability
                "Source JSON File": str(json_path),
                "Source Repository / Project": project_name,
                "Full Crypto Properties": flatten_crypto_properties(
                    crypto_properties
                ),
            }

    log.info(
        "Processed %d valid JSON files; %d parse errors; "
        "%d cryptographic-asset matches before deduplication; "
        "%d unique cryptographic assets retained.",
        files_seen,
        files_with_errors,
        matches_before_dedup,
        len(unique_assets),
    )

    return list(unique_assets.values())


# Excel export # ---------------------------------------------------------------------------

def write_to_xlsx(records: list[dict]) -> Path:
    """
    Write the extracted cryptographic assets to a formatted XLSX workbook.
    Applies a full-row background color based on pqaudit:severity.
    """
    workbook = Workbook()
    worksheet = workbook.active
    worksheet.title = "Cryptographic Assets"

    header_fill = PatternFill("solid", fgColor="FF1F4E78")
    header_font = Font(color="FFFFFFFF", bold=True)

    worksheet.append(HEADERS)

    for column_index, _ in enumerate(HEADERS, start=1):
        cell = worksheet.cell(row=1, column=column_index)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
            wrap_text=True,
        )

    for row_number, record in enumerate(records, start=2):
        severity = str(record.get("Severity", "")).strip().lower()
        row_fill = PatternFill(
            "solid",
            fgColor=get_row_color(severity),
        )

        for column_index, header in enumerate(HEADERS, start=1):
            cell = worksheet.cell(
                row=row_number,
                column=column_index,
                value=record.get(header, ""),
            )

            # Apply the severity color to every cell in the row.
            cell.fill = row_fill
            cell.alignment = Alignment(
                vertical="top",
                wrap_text=True,
            )

    for column_index, header in enumerate(HEADERS, start=1):
        max_length = len(header)

        for row in worksheet.iter_rows(
            min_row=2,
            min_col=column_index,
            max_col=column_index,
            values_only=True,
        ):
            value = row[0]
            if value is not None:
                max_length = max(max_length, len(str(value)))

        worksheet.column_dimensions[get_column_letter(column_index)].width = min(
            max_length + 2, 60
        )

    worksheet.freeze_panes = "A2"
    worksheet.auto_filter.ref = worksheet.dimensions

    OUTPUT_XLSX.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(OUTPUT_XLSX)

    return OUTPUT_XLSX


# Entry point # ---------------------------------------------------------------------------

def main() -> None:
    try:
        records = extract_unique_cryptographic_assets()
        output_file = write_to_xlsx(records)

        log.info("Created XLSX: %s", output_file)
        log.info("Unique cryptographic assets exported: %d", len(records))

    except Exception:
        log.exception("CBOM cryptographic asset inventory generation failed")
        raise


if __name__ == "__main__":
    main()