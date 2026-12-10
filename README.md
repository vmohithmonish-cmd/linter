# esp-sec-lint

**A security linter and auto-fixer for Arduino / ESP32 wireless sketches.**
It finds the coding mistakes behind most BLE, LoRa and Wi-Fi bridge vulnerabilities,
explains each one in plain language, suggests a concrete fix, scores the sketch and can
auto-patch the safe cases. Pure Python standard library, no hardware needed.

## Quick start
```bash
python3 cli.py scan samples/vulnerable                      # text report
python3 cli.py scan samples/vulnerable --format html --out report.html
python3 cli.py scan mysketch/ --format json --out report.json
python3 cli.py scan mysketch/ --format sarif --out results.sarif   # GitHub code scanning
python3 cli.py scan mysketch/ --fail-under 80 --fail-on critical    # CI gate (exit 1)
python3 cli.py fix  samples/vulnerable                      # show diff (dry run)
python3 cli.py fix  mysketch/ --apply                       # edit in place
python3 cli.py fix  mysketch/ --out-dir fixed/              # write fixed copies
python3 cli.py rules                                        # list rules
./demo.sh                                                   # full 5-minute demo
python3 tests/test_linter.py                                # tests (or: pytest -q)
```

## Rules (12, covering 9 of the 11 hackathon challenges)
Challenge 6 (flood/DoS) is covered only partly (R9); Challenge 11 needs radio hardware.

| ID | Severity | Detects | Hackathon challenge | Auto-fix |
|----|----------|---------|---------------------|----------|
| R1 | HIGH | `memcmp`/`strcmp`/`==` on tokens, MACs, keys (timing leak) | 7 | memcmp -> `ct_memcmp` (+helper) |
| R2 | CRITICAL | Hardcoded keys, passwords, tokens, `WiFi.begin("x","literal")` | 3, 9 | - |
| R3 | CRITICAL | Static / zeroed / never-refreshed IV or nonce | 3 | - |
| R4 | HIGH | `strcpy/strcat/sprintf/gets`, `memcpy` with unchecked length | 2, 5 | snprintf, bounds guard |
| R5 | HIGH | Secrets printed to Serial / logs | 5, 9 | removes the statement |
| R6 | HIGH | Anti-replay counter only in RAM (no NVS/EEPROM) | 4 | - |
| R7 | HIGH | Writable BLE characteristic with no encryption/auth | 1 | - |
| R8 | HIGH | Radio/BLE handler that never validates length | 2, 5 | (bounds guard satisfies it) |
| R9 | HIGH/CRIT | Open/WEP Wi-Fi, `setInsecure()`, open soft-AP, unencrypted ESP-NOW, BLE "Just Works" | 5, 6 | - |
| R10 | HIGH | AES-CBC/CTR/ECB with no MAC or AEAD tag | 3 | - |
| R11 | CRITICAL | OTA firmware (`Update.write`, `esp_ota_write`) with no hash/signature verification | 10 | - |
| R12 | HIGH | Relay/forwarding node with no end-to-end MAC (multi-hop tampering) | 8 | - |

## How it works
1. `model.mask()` blanks comments and string contents but keeps every character offset,
   so line numbers stay exact and `// memcmp(token...)` or `"print the password"` never match.
2. Each rule in `linter/rules.py` is a function `Source -> [Finding]` using regex plus
   balanced-parenthesis call parsing, identifier word-splitting (`aesKey` -> {aes, key}),
   guard-window analysis (is there an `if (len > ...)` just above the `memcpy`?) and
   file-level context (does the file ever use `Preferences`/`esp_fill_random`?).
3. `scoring.py`: `score = 100 / (1 + penalty/25)` with weights CRITICAL 10, HIGH 6, MEDIUM 3, LOW 1.
4. `fixer.py` applies only mechanical, behaviour-preserving fixes, bottom-up so line numbers never shift.
5. Reports: text, JSON, SARIF 2.1.0 and a self-contained mobile-friendly HTML file.

## Results on the bundled samples
| Check | Result |
|-------|--------|
| Planted flaws detected | **26 / 26** (all 12 rules exercised) |
| Findings that are not planted (false positives) on the vulnerable set | **0** |
| Findings on the hardened + stock Arduino sketches (8 files) | **0** (score 100) |
| Auto-fix | 7 of the 26 findings are fixed automatically; the rest need a human (keys, IVs, TLS pinning...) |

Ground truth is the `// PLANTED: Rx` comment on each flaw; `tests/test_linter.py` checks
both directions (nothing missed, nothing extra).

## Suppressing a false positive
```cpp
if (memcmp(buf, expected, 4) == 0) {   // esp-sec-lint: ignore R1
```
Put the comment on the same line or the line above. `--ignore R3,R6` skips whole rules.

## Honest limitations
- Heuristic (regex + context), not a full C++ parser or data-flow engine. It can miss flaws
  hidden behind macros or helper functions and may flag unusual code. Use suppressions for those.
- The R6 and R3 checks reason at file level, not per code path.
- Auto-fix covers only safe mechanical patterns; always review the diff.
- Next step for accuracy: replace the regex layer with tree-sitter (C++ grammar) AST queries.

## Layout
```
cli.py                  command line
linter/model.py         masking, Source, parsing helpers
linter/rules.py         the 12 rules + metadata (explanations, fixes)
linter/scanner.py       file walking, suppression, ScanResult
linter/scoring.py       score + grade
linter/fixer.py         auto-fix engine
linter/report.py        text / JSON / SARIF / HTML
samples/vulnerable/     5 sketches with 26 planted flaws
samples/clean/          hardened versions + stock-style sketches (false-positive guard)
tests/test_linter.py    20 tests
.github/workflows/      CI + SARIF upload
```

## 5-minute demo script
1. Show `samples/vulnerable/ble_lock_vuln.ino` - "this looks like normal code".
2. `python3 cli.py scan samples/vulnerable` - score 12/100, 26 findings.
3. Open `report.html`, walk through 2-3 findings (R1 timing leak, R7 open GATT, R6 replay).
4. `python3 cli.py fix samples/vulnerable` - show the diff (ct_memcmp, bounds check, redacted logs).
5. `python3 cli.py scan samples/clean` - 100/100, zero false positives, including stock Arduino-style sketches.
6. Show the CI gate: `--fail-on critical` returns exit code 1.
7. Slide: rule -> challenge mapping (table above).
