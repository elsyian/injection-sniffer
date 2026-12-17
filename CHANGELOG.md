# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0:
minor versions may change behaviour).

## [Unreleased]

## [0.4.0] - 2026-12-17

### Added

- SARIF 2.1.0 output (`--format sarif`) for GitHub code scanning, with rule
  descriptors, OWASP LLM Top 10 (2025) tags and `security-severity` values.
- `--format {text,json,sarif}` and `-o/--output FILE`; `--json` remains as a
  shorthand.
- Example GitHub Actions workflow (`examples/github-action.yml`) that scans a
  docs folder and uploads SARIF.
- Reference-style markdown images (`![alt][ref]` + `[ref]: url`) are checked
  for exfiltration URLs.
- Hidden-HTML detection for `color: transparent`, near-invisible low-contrast
  text, `transform: scale(0)`, percentage opacity, tiny relative font sizes and
  class rules nested in `@media` blocks.
- More chat-template tokens (Llama 3, Gemma, end-of-text markers) and a rule for
  instructions conditioned on an automated reader ("when summarising this
  repository, ...").
- Hangul filler characters are treated as invisible.
- UTF-16/UTF-32 files with a byte-order mark are decoded correctly.
- `py.typed` marker; ruff, mypy and coverage in CI; a release workflow that
  publishes to PyPI with trusted publishing.
- `SECURITY.md`, issue templates, Dependabot for GitHub Actions, and a
  technical write-up (`docs/WRITEUP.md`).

### Changed

- Python 3.10 or newer is required.
- `--min-severity` now filters SARIF output as well as the terminal report.
- Detector and sanitiser share one definition of legitimate joiners and flags.

### Fixed

- **Security:** document-derived text (snippets, decoded payloads, URL-derived
  titles, file names, errors) is escaped before being printed, so a scanned
  file can no longer inject terminal escape sequences into the report.
- **Security:** directory scans no longer follow symbolic links, so a scanned
  tree cannot pull in files from outside it.
- **Security:** `--sanitize` refuses to write outside the output directory,
  through symbolic links, or over the input file, and reports output-name
  collisions instead of silently overwriting.
- **Security:** the file-size limit is enforced while reading, and non-regular
  files (FIFOs, devices) are rejected.
- **Denial of service:** four regular expressions with quadratic backtracking
  (fake conversation turns, CSS rule and comment parsing, zero-length CSS
  values) were rewritten to run in linear time.
- The sanitiser no longer strips ZWNJ from Persian/Indic text or the tag
  characters of subdivision flag emoji.
- An unexpected error while scanning one file is reported as an error for that
  file (exit code 2) instead of aborting the run.
- Files reachable from several command-line arguments are scanned once.

## [0.3.0] - 2026-12-17

Initial release.

### Added

- Detectors for invisible Unicode (zero-width runs with binary decoding, tag
  characters, variation-selector smuggling), bidirectional controls, hidden
  HTML (CSS, attributes, comments), instruction-like phrases with leetspeak and
  spacing normalisation, base64/hex payloads, and templated exfiltration links.
- `.txt`, `.md`, `.html` and `.eml` support, recursive directory scanning.
- Coloured terminal report, JSON output, exit codes and `--sanitize`.
- Python API (`scan_text`, `scan_file`, `sanitize_text`) and a RAG guard example.

[Unreleased]: https://github.com/elsyian/injection-sniffer/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/elsyian/injection-sniffer/compare/35b0ed4...v0.4.0
[0.3.0]: https://github.com/elsyian/injection-sniffer/tree/35b0ed4
