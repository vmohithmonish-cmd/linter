# Challenge 12: Embedded Wireless Security Linter and Auto-Fixer

**Track:** 6 - Open Innovation (Cybersecurity)   **Difficulty:** Intermediate to Advanced   **Hardware:** none (software only)

## Problem
Most vulnerabilities in embedded wireless devices (BLE locks, LoRa nodes, Wi-Fi bridges, OTA updaters)
start as small coding mistakes in Arduino/ESP32 sketches: non-constant-time token comparisons, hardcoded
keys, reused IVs, unbounded copies of radio payloads, replay counters kept only in RAM, secrets printed to
Serial, unsigned firmware updates and relays that forward unauthenticated data. General-purpose analyzers do
not understand these embedded wireless patterns, so the flaws ship unnoticed.

## Minimum outcome
A tool that scans `.ino`/`.cpp` sketches and (1) detects at least 8 wireless-security vulnerability classes,
(2) reports file, line, severity, a plain-language explanation and a concrete fix for each finding, and
(3) outputs a security score with a JSON or HTML report.

## Required demonstration
- Scan a deliberately vulnerable sketch set: every planted flaw is detected.
- Scan hardened and stock Arduino sketches: zero false positives.
- Apply the fixes and show the score improving on a re-scan.

## Optional extensions (all implemented)
Auto-patch with a diff, SARIF output, a CI gate that blocks pull requests on critical findings,
and a mapping of every rule to hackathon Challenges 1-10.

## Why it is open innovation
It is not tied to a single protocol or attack. It protects the whole development pipeline of embedded
wireless devices and teams can extend it simply by adding rules.
