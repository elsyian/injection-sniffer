# Commit plan

A suggested order for building this repository up in small, reviewable
commits. It is only a guide: make each commit when you actually do the work,
run `python -m unittest discover -s tests -v` before each one, and adjust
freely. (Tests that import modules not yet added should be committed together
with those modules.)

1. **`chore: initial project skeleton`**
   `pyproject.toml`, `LICENSE`, `.gitignore`, `.gitattributes`, a short `README.md`,
   `injection_sniffer/__init__.py` (version only), `injection_sniffer/__main__.py`

2. **`feat: core data model and text utilities`**
   `injection_sniffer/models.py`, `injection_sniffer/textutils.py`

3. **`feat(unicode): detect zero-width, tag-character and bidi smuggling`**
   `injection_sniffer/detectors/__init__.py`, `injection_sniffer/detectors/base.py`,
   `injection_sniffer/detectors/unicode.py`, `injection_sniffer/scoring.py`,
   `injection_sniffer/scanner.py`, `injection_sniffer/loaders.py` (text only at first),
   `tests/test_unicode.py`

4. **`feat(phrases): weighted instruction-phrase rules with leetspeak normalisation`**
   `injection_sniffer/rules.py`, `injection_sniffer/detectors/phrases.py`,
   `tests/test_phrases.py` (phrase + normalisation tests)

5. **`feat(html): classify hidden, comment and attribute text in HTML`**
   `injection_sniffer/htmlparse.py`, `injection_sniffer/detectors/html.py`,
   loader support for `.html`/`.htm`/`.md`, `tests/test_html.py`

6. **`feat(encoded): flag base64/hex blobs that decode to instructions`**
   `injection_sniffer/detectors/encoded.py`, encoded tests in `tests/test_phrases.py`

7. **`feat(links): detect templated exfiltration URLs in images and links`**
   `injection_sniffer/detectors/links.py`, `tests/test_links.py`

8. **`feat(email): scan .eml text and HTML parts and headers`**
   `injection_sniffer/loaders.py` (email + directory walking), `tests/test_scanner.py`

9. **`feat(cli): coloured terminal report, JSON output and exit codes`**
   `injection_sniffer/cli.py`, `injection_sniffer/report.py`, CLI tests in
   `tests/test_cli_and_sanitize.py`

10. **`feat(sanitize): write cleaned copies with hidden content removed`**
    `injection_sniffer/sanitize.py`, sanitiser tests in `tests/test_cli_and_sanitize.py`

11. **`test: add generated sample corpus and end-to-end tests`**
    `samples/make_samples.py`, `samples/clean/*`, `samples/malicious/*`, `tests/test_samples.py`

12. **`ci: run tests on Python 3.9 and 3.12`**
    `.github/workflows/ci.yml`

13. **`docs: RAG guard example`**
    `examples/rag_guard.py`

14. **`docs: full README with real output, scoring and OWASP/ATLAS mapping`**
    `README.md`, `COMMIT_PLAN.md`
