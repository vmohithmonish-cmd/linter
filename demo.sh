#!/usr/bin/env bash
# 5-minute demo: vulnerable -> scan -> report -> auto-fix -> rescan -> clean
set -e
cd "$(dirname "$0")"
echo "=== 1. Scan the vulnerable sketches ===";           python3 cli.py scan samples/vulnerable || true
echo; echo "=== 2. HTML report ===";                        python3 cli.py scan samples/vulnerable --format html --out report.html || true
echo; echo "=== 3. Auto-fix (dry run: shows the diff) ==="; python3 cli.py fix samples/vulnerable
echo; echo "=== 4. Write fixed copies and re-scan ===";     python3 cli.py fix samples/vulnerable --out-dir fixed >/dev/null
python3 cli.py scan fixed | tail -3 || true
echo; echo "=== 5. Hardened sketches ===";                  python3 cli.py scan samples/clean
echo; echo "=== 6. CI gate (exit code 1 = pull request blocked) ==="
python3 cli.py scan samples/vulnerable --fail-on critical >/dev/null || echo "exit code: $?"
