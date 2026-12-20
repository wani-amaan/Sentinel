# Detection Methodology

SENTINEL combines multiple local signals rather than relying on raw regex matches alone:

1. **Signature Matching:** 18 modular YAML rules under `rules/providers/` and `rules/generic/` covering provider tokens, private keys, and generic secret assignments.
2. **Shannon Entropy:** Scores character randomness to separate structured credentials from simple strings.
3. **Context & Placeholder Analysis:** Evaluates variable names, benign qualifiers, test-path indicators, and placeholder patterns from `rules/exclusions/defaults.yaml`.
   - Phase 7 added targeted demotion for `^(test|testing|demo)[_-][a-z0-9_-]*(key|token|secret|password|pass|salt|value|val|cred|id)$` (e.g., `test-gemini-key`, `test-salt-value`).
   - Placeholder indicators **lower confidence to `LOW`** instead of silently hiding findings, so real keys accidentally committed in tests remain reviewable.
4. **Python AST Inspection:** Analyzes Python assignments/literals directly during working-tree and staged-index scans.
5. **Multiline Analysis:** Full multiline analysis runs on working-tree files and staged index blobs. In Git history diffs, `analyze_git_history()` buffers contiguous same-change-type diff hunks (in streaming chunks of 2,000 lines / 256 KB with an 80-line overlap (up to 16 KB) on mid-hunk flushes so large commits never split a multiline secret) and scans each block via `scanner.scan_text()` (covering PEM blocks and general multiline secrets).

## Exposure Lifecycle Classification

Every finding and historical exposure is classified via `ExposureStatus`:

- `current_only`: Present in current working tree only.
- `current_and_historical`: Present in both working tree and past Git commits.
- `historical_deleted`: Removed from current working tree, still present in Git history.
- `reappeared`: Previously removed, then reintroduced in a later commit.
- `staged_index`: Present in the exact Git index staged for commit.
- `unstaged_diff`: Present in unstaged working-tree diff only.

**Important:** Deleting a secret from code never removes it from Git history and **does NOT revoke** a leaked credential. Because SENTINEL operates offline with zero uploads, revocation status is always reported as `UNVERIFIED`.
