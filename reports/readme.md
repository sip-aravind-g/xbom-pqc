# @Author: Aravind G
# @Date: 11-Nov-2026
# @Description: CBOM Cryptographic Asset Inventory Extractor
# @email: aravindg@hpe.com 

**Python | CycloneDX CBOM JSON | PQAudit Metadata | Cryptographic Asset Discovery | Excel Reporting**

## 1. Overview

The CBOM Cryptographic Asset Inventory Extractor is a Python-based security assessment utility designed to discover, extract, consolidate, deduplicate, and classify cryptographic assets from multiple Cryptographic Bill of Materials (CBOM) JSON files.

The utility recursively scans a configured directory containing CBOM JSON documents, identifies components classified as `cryptographic-asset`, extracts their cryptographic properties and associated security assessment metadata, and generates a consolidated Excel inventory.

The resulting workbook provides a centralized view of cryptographic assets, including their algorithm characteristics, security classifications, PQAudit findings, remediation recommendations, source-code evidence, and repository traceability.

### Primary objectives

- Consolidate cryptographic asset information from multiple CBOM JSON files.
- Identify cryptographic components across nested JSON structures.
- Extract cryptographic algorithm characteristics.
- Preserve original component `bom-ref` identifiers.
- Capture PQAudit security assessment metadata.
- Maintain source-code evidence and project traceability.
- Generate a severity-classified Excel inventory for security analysis and PQC assessment.

## 2. Key capabilities

| Capability | Description |
|---|---|
| Recursive JSON discovery | Discovers JSON files throughout the configured directory and its subdirectories. |
| Cryptographic asset identification | Identifies components with `type=cryptographic-asset`. |
| Algorithm extraction | Extracts primitive, variant and crypto functions. |
| BOM reference preservation | Retains the original `bom-ref` without normalization. |
| Asset classification | Extracts asset type and classical and NIST quantum security levels. |
| PQAudit enrichment | Captures severity, confidence, remediation effort, detection method and recommended replacement. |
| Evidence extraction | Captures source file, line, offset, symbol and additional context from the first evidence occurrence. |
| Deduplication | Retains one record per unique raw `bom-ref`. |
| Severity visualization | Applies severity-based background colors to Excel rows. |
| Repository traceability | Records the source JSON file and repository/project identity. |
| Consolidated reporting | Generates a single XLSX workbook containing the extracted inventory. |

## 3. Architecture and processing workflow

The utility follows a sequential extraction and reporting architecture.

```text
                 CBOM JSON ROOT DIRECTORY
                           |
                           v
                 Recursive JSON Discovery
                           |
                           v
                    JSON File Parsing
                           |
                           v
               Recursive Component Traversal
                           |
                           v
             Identify cryptographic-asset
                           |
                           v
              Extract cryptoProperties
                           |
                           v
               Extract algorithmProperties
                           |
                           v
                Extract PQAudit Metadata
                           |
                           v
                Extract Evidence Details
                           |
                           v
                 BOM Ref Deduplication
                           |
                           v
              Consolidated Asset Inventory
                           |
                           v
                 Excel Workbook Builder
                           |
                           v
             Severity-Based Row Formatting
                           |
                           v
              Cryptographic Asset Inventory
                           XLSX
```

### Processing stages

**Stage 1 – JSON discovery**

The extractor recursively discovers all `.json` files under the configured scan root using Python's `Path.rglob()`.

**Stage 2 – JSON parsing**

Each JSON document is loaded using Python's JSON parser. Invalid JSON, encoding failures and file-access errors are logged and skipped.

**Stage 3 – Component discovery**

The recursive component iterator traverses nested dictionaries and lists and identifies objects whose component type matches:

`cryptographic-asset`

**Stage 4 – Cryptographic property extraction**

The extractor retrieves the following information from `cryptoProperties.algorithmProperties`:

- `primitive`
- `variant`
- `cryptoFunctions`

It also extracts asset classification and security-level attributes.

**Stage 5 – PQAudit metadata extraction**

The utility reads assessment metadata from the component's `properties` array.

**Stage 6 – Evidence extraction**

The first available evidence occurrence is captured to maintain source-code traceability.

**Stage 7 – Deduplication**

Assets are consolidated using their original `bom-ref` as the unique dictionary key. The first occurrence is retained.

**Stage 8 – Excel generation**

The consolidated records are written into an XLSX workbook with severity-based row coloring, column sizing, frozen headers and automatic filtering.

## 4. Technology stack and dependencies

| Technology | Purpose |
|---|---|
| Python 3.9+ | Core implementation |
| pathlib | Recursive filesystem discovery and path handling |
| json | CBOM JSON parsing |
| logging | Operational logging and error reporting |
| openpyxl | Excel workbook generation |
| CycloneDX CBOM JSON | Cryptographic asset input format |
| PQAudit metadata | Security assessment enrichment fields |

### Python dependency

The utility requires the `openpyxl` package.

Install the dependency:

```bash
python3 -m pip install openpyxl
```

Verify installation:

```bash
python3 -c "import openpyxl; print(openpyxl.__version__)"
```

## 5. Configuration

The scan directory and output workbook are configured directly in the Python source.

### Current configuration

```python
SCAN_ROOT = Path(
    "/Users/<file path>"
)

OUTPUT_XLSX = Path(
    "/Users/<file path>/PQC-Assessment-Cryptographic-Assets.xlsx"
)

JSON_FILE_PATTERN = "*.json"

TARGET_TYPE = "cryptographic-asset"
```

### Configuration parameters

| Parameter | Description |
|---|---|
| `SCAN_ROOT` | Root directory containing CBOM JSON files. |
| `OUTPUT_XLSX` | Destination path for the consolidated Excel workbook. |
| `JSON_FILE_PATTERN` | JSON discovery pattern. |
| `TARGET_TYPE` | Component type used for cryptographic asset identification. |

**Important:** Update `SCAN_ROOT` and `OUTPUT_XLSX` before executing the utility in another environment. The current implementation uses absolute macOS filesystem paths.

## 6. Extracted inventory fields

The generated Excel workbook contains 22 columns.

| No. | Field | Description |
|---:|---|---|
| 1 | Variant | Cryptographic algorithm variant. |
| 2 | Name | Cryptographic component name. |
| 3 | BOM Ref | Original component BOM reference. |
| 4 | Primitive | Cryptographic primitive. |
| 5 | Crypto Functions | Associated cryptographic functions. |
| 6 | Asset Type | Cryptographic asset classification. |
| 7 | Classical Security Level | Classical security level from CBOM metadata. |
| 8 | NIST Quantum Security Level | NIST quantum security level from CBOM metadata. |
| 9 | Description | Component description. |
| 10 | Severity | PQAudit severity classification. |
| 11 | Confidence | PQAudit detection confidence. |
| 12 | Remediation Effort | Estimated remediation effort from PQAudit metadata. |
| 13 | Detection Method | Detection method reported by PQAudit. |
| 14 | Recommended Replacement | Suggested cryptographic replacement. |
| 15 | Evidence File | Source-code evidence location. |
| 16 | Evidence Line | Source-code line number. |
| 17 | Evidence Offset | Evidence offset. |
| 18 | Evidence Symbol | Associated source-code symbol. |
| 19 | Additional Context | Additional evidence context. |
| 20 | Source JSON File | Original CBOM JSON file path. |
| 21 | Source Repository / Project | Project identity extracted from CBOM metadata. |
| 22 | Full Crypto Properties | Flattened representation of the complete `cryptoProperties` object. |

### PQAudit property mappings

The utility extracts the following custom component properties:

| CBOM property name | Excel field |
|---|---|
| `pqaudit:severity` | Severity |
| `pqaudit:confidence` | Confidence |
| `pqaudit:effort` | Remediation Effort |
| `pqaudit:detectionMethod` | Detection Method |
| `pqaudit:replacement` | Recommended Replacement |

If a property is absent, the corresponding field is exported as an empty string.

## 7. Severity classification and visualization

The Excel workbook applies full-row background coloring based on the extracted PQAudit severity.

| Severity | Excel color | Hex color |
|---|---|---|
| Critical | Red | `#FFC7CE` |
| High | Orange/yellow | `#FFD966` |
| Medium | Light blue | `#BDD7EE` |
| Safe | Light green | `#C6EFCE` |
| Unclassified | White | `#FFFFFF` |

Severity matching is case-insensitive.

The implementation uses the `pqaudit:severity` property to determine the row color.

**Note:** The colors are reporting indicators. They do not independently calculate or validate cryptographic risk.

## 8. Execution instructions

### Step 1 – Prepare the environment

```bash
python3 -m pip install openpyxl
```

### Step 2 – Configure input and output paths

Update the following variables in the Python script:

```python
SCAN_ROOT = Path("/path/to/cbom/json/files")

OUTPUT_XLSX = Path(
    "/path/to/output/Cryptographic_Asset_Inventory.xlsx"
)
```

### Step 3 – Execute the extractor

Assuming the script is named `cbom_crypto_inventory.py`:

```bash
python3 cbom_crypto_inventory.py
```

### Step 4 – Review the generated workbook

The utility creates the output directory automatically if it does not exist.

The generated workbook is:

```text
Cryptographic_Asset_Inventory.xlsx
```

Open the workbook using Microsoft Excel, LibreOffice Calc or another compatible spreadsheet application.

## 9. Logging and operational visibility

The utility uses Python's built-in logging framework.

Default logging configuration:

```python
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
)
```

### Operational events

The extractor reports:

- JSON files successfully processed.
- JSON parsing errors.
- Cryptographic asset matches before deduplication.
- Unique cryptographic assets retained.
- Final XLSX output location.
- Total number of exported assets.

Example of successful execution:

```text
2026-11-26 20:00:00 | INFO     | Processed 335 valid JSON files; 0 parse errors; 5000 cryptographic-asset matches before deduplication; 3200 unique cryptographic assets retained.

2026-11-26 20:00:01 | INFO     | Created XLSX: /path/to/Cryptographic_Asset_Inventory.xlsx

2026-11-26 20:00:01 | INFO     | Unique cryptographic assets exported: 3200
```

The above is an illustrative execution example, not a measured result.

## 10. Error handling

The implementation handles several common operational errors.

| Scenario | Current behavior |
|---|---|
| Scan directory does not exist | Raises `FileNotFoundError`. |
| No JSON files found | Logs a warning and continues with an empty inventory. |
| Invalid JSON | Logs a warning and skips the affected file. |
| Invalid text encoding | Logs a warning and skips the affected file. |
| File-access failure | Logs a warning and skips the affected file. |
| Cryptographic asset without `bom-ref` | Logs a warning and skips the component. |
| Duplicate `bom-ref` | Retains the first occurrence. |
| Missing optional metadata | Exports an empty value. |
| Unknown severity | Uses the default white row background. |
| Workbook generation failure | Logs the exception and propagates the error. |

## 11. Data integrity and deduplication

The utility preserves the original `bom-ref` exactly as provided in the source JSON.

The deduplication operation is:

```python
dedup_key = bom_ref

if dedup_key in unique_assets:
    continue

unique_assets[dedup_key] = asset_record
```

### Important deduplication behavior

- The original `bom-ref` is not normalized.
- Only one record is retained for each identical `bom-ref`.
- The first occurrence encountered is preserved.
- Later occurrences with the same reference are ignored.
- No cross-file metadata merging is performed.

Consequently, the output represents a deduplicated inventory, not a merged aggregation of all metadata associated with duplicate references.

## 12. Excel workbook features

The generated workbook includes:

- Worksheet name: `Cryptographic Assets`
- Dark-blue header background.
- White bold header text.
- Severity-based full-row coloring.
- Wrapped cell content.
- Automatically calculated column widths.
- Maximum column width of 60 characters.
- Frozen header row (`A2`).
- Automatic Excel filtering across the populated worksheet.

The output workbook is overwritten when the script is executed again using the same destination path.

## 13. Security considerations and engineering limitations

The following considerations are relevant when using this utility in an enterprise security assessment environment.

| Area | Current implementation | Recommended enhancement |
|---|---|---|
| Filesystem configuration | Absolute filesystem paths | Support command-line arguments or environment variables. |
| JSON validation | JSON syntax parsing | Add CBOM schema validation. |
| Deduplication | First occurrence wins | Introduce configurable conflict detection and metadata reconciliation. |
| Evidence extraction | First evidence occurrence | Capture all evidence occurrences. |
| Error handling | Handles file parsing and access errors | Add structured error reporting and malformed component handling. |
| Logging | Console logging | Add configurable file logging and execution summaries. |
| Excel security | Writes extracted values directly | Sanitize untrusted strings to mitigate spreadsheet formula injection. |
| Large inventories | Loads all assets into memory | Consider streaming and memory-efficient processing. |
| Output integrity | Saves directly to the destination | Consider temporary-file generation and atomic replacement. |
| Testing | No automated tests included | Add unit, integration and regression tests. |
| Data provenance | Records source JSON path | Add input file hashes and execution metadata. |

### Important security caveats

1. The tool does not independently validate the cryptographic strength of discovered algorithms.
2. It does not establish whether an algorithm is quantum-safe.
3. It does not perform cryptographic source-code scanning itself; it extracts information already present in CBOM JSON documents.
4. It does not perform cryptographic remediation or modify source repositories.
5. It does not merge conflicting duplicate asset records.
6. It does not validate that all input JSON documents conform to a particular CycloneDX or CBOM schema version.

The NIST Quantum Security Level field is extracted from the input document; it is not independently assessed or verified by this utility.

## 14. Recommended enterprise enhancements

The following enhancements could evolve this utility into a more comprehensive cryptographic asset intelligence and PQC assessment reporting platform.

**Phase 1 – Data integrity and validation**
- CycloneDX CBOM schema validation.
- Component structure validation.
- Missing-property and malformed-asset detection.
- Duplicate reference conflict reporting.
- Source file integrity hashing.

**Phase 2 – Advanced cryptographic intelligence**
- Cryptographic algorithm categorization.
- Classical versus post-quantum classification.
- Quantum-safe, not-applicable and unknown classification support.
- Cryptographic algorithm lifecycle tracking.
- Deprecated and weak algorithm identification using maintained policy references.

**Phase 3 – Consolidated CBOM intelligence**
- Cross-repository asset reconciliation.
- Evidence aggregation.
- CBOM comparison across releases.
- Cryptographic asset change detection.
- Historical inventory and trend analysis.

**Phase 4 – Enterprise reporting**
- Executive-level PQC assessment dashboards.
- Risk and remediation prioritization.
- Cryptographic asset coverage metrics.
- Product and container-level assessment reports.
- Automated reporting pipeline integration.

These are proposed enhancements, not existing capabilities.

## 15. Intended use cases

The utility is suitable for supporting:

- Product-level cryptographic asset inventory.
- Container image CBOM consolidation.
- PQAudit assessment reporting.
- Post-quantum cryptography (PQC) readiness assessments.
- Cryptographic algorithm discovery reporting.
- Software supply chain security analysis.
- Cryptographic asset traceability.
- Release-to-release cryptographic inventory comparisons.

## 16. Repository structure

Suggested repository organization:

```text
cbom-cryptographic-inventory/
│
├── README.md
├── cbom_crypto_inventory.py
│
├── requirements.txt
│
├── input/
│   └── cbom/
│       ├── application-1-cbom.json
│       └── application-2-cbom.json
│
├── output/
│   └── Cryptographic_Asset_Inventory.xlsx
│
├── logs/
│
└── tests/
    └── test_cbom_crypto_inventory.py
```

Suggested `requirements.txt`:

```text
openpyxl>=3.1
```

The directory structure is a recommended organization; the current script does not automatically create or require all these directories.

## 17. License and contribution

No license or contribution policy is specified in the supplied source code.

Before publishing this utility as an open-source project, establish an appropriate software license, contribution guidelines, security reporting process and supported Python versions.

---

## 18. Summary

The CBOM Cryptographic Asset Inventory Extractor provides a consolidated reporting mechanism for extracting cryptographic assets from multiple CBOM JSON documents.

By combining recursive JSON discovery, cryptographic property extraction, PQAudit metadata enrichment, BOM reference deduplication, source evidence traceability and severity-based Excel reporting, it supports structured cryptographic asset visibility across software and container assessment outputs.

**Primary output:**

`Cryptographic_Asset_Inventory.xlsx`

**Primary objective:**

Establish a centralized, traceable cryptographic asset inventory to support product security operations, cryptographic risk analysis and post-quantum cryptography readiness assessments.