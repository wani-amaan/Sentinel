# Detection Methodology

SENTINEL combines four complementary signals instead of relying on a single regex pass:

1. **Modular Signature Matching (`packages/detectors/rules.py`)**
   YAML rules under `rules/providers/` and `rules/generic/` match provider-specific tokens, multiline private key blocks, database URLs, JWTs, bearer headers, and generic credential assignments. Lines over 20,000 characters are skipped safely to avoid pathological backtracking.

2. **Shannon Entropy Analysis (`packages/detectors/entropy.py`)**
   Measures character randomness in bits per character alongside charset classification (`hex`, `base64`, `alphanumeric`, `other`). Short strings (< 20 chars) carry an explicit short-sample caveat rather than inflated certainty.

3. **Context Analysis (`packages/detectors/context.py`)**
   Inspects variable names, comments, environment-variable references (`os.environ`, `getenv`), test/doc paths, and placeholder patterns. Weak context lowers confidence without silently deleting the finding.

4. **Python AST Analysis (`packages/detectors/python_ast.py`)**
   Uses Python's standard-library `ast` module (never executing target code) to catch assignments, annotated assignments, nested dicts, keyword arguments, and concatenated string literals. Syntax errors are handled gracefully.

## Correlation & No Silent Suppression

When multiple detectors flag the same span, `SentinelScanner` correlates signals into a single finding, prefers more specific provider rules over generic patterns, assigns an honest confidence level (`high`, `medium`, `low`), and preserves low-confidence or placeholder matches so reviewers remain in control.

## Git Historical Exposure

Removing a secret from the working tree does **not** erase it from Git history or revoke it at the provider. `packages/git_analysis/forensics.py` streams `git log` output with `shell=False`, records first/latest seen commits, tracks deletions and reappearances, checks containing branches, and explicitly flags that historical exposure requires credential rotation.
