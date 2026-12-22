# WiFi Doctor

A Windows tool that suggests why your internet is slow.

## Features
- Signal, latency and DNS checks, with an optional speed test
- Per-app network usage (needs administrator)
- Live latency graph, health score, device list and check history

## Run
Install Python 3 on Windows, download this repository, then run:

    py wifi_doctor.py

The dashboard opens in Edge or Chrome and is served only to your own computer.

## Limits
- Early version: check results and per-app measurement still need testing on Windows.
- It names a likely cause, not a proven one.
- It cannot see how much data other devices on your Wi-Fi use.
- Expects English-language Windows.
