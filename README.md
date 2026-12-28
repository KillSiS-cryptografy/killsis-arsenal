# killsis-arsenal

Terminal defensive and lab hardware toolkit. It analyzes your own network, cards, USB devices, radio spectrum and IR captures. Every module that needs hardware says so up front with the exact part and an approximate price, and every module has a clearly labeled demo mode so you can see the flow with no hardware attached.

Python standard library only. No install step.

## Run

```
python3 arsenal.py doctor
python3 arsenal.py menu
python3 arsenal.py wifi
python3 arsenal.py wifi --demo
python3 arsenal.py sdr --demo
python3 arsenal.py nfc --demo
python3 arsenal.py usb --watch
python3 arsenal.py ble --demo
python3 arsenal.py netwatch
python3 arsenal.py ir capture.ir
python3 arsenal.py stats
```

Copy `config.example.json` to `config.json` to change thresholds, tool paths, parts and prices.

## Modules

- `doctor` / `hardware` — scans USB, serial ports and system tools, reports READY or NEEDS ADAPTER / NEEDS ANTENNA per module.
- `sdr` — RTL-SDR through `rtl_power` / `rtl_sdr` when present: spectrum scan, peak list, ASCII waterfall, IQ record command builder, pure-Python OOK pulse decoding from samples. Demo mode uses a synthetic spectrum.
- `wifi` — audit of networks around you through `nmcli`, `iw` or `netsh`: encryption grade A-F, rogue AP detection (same SSID, different BSSID, weaker security), channel congestion, monitor-mode capability check. Scan history feeds `stats`.
- `nfc` — PN532 serial frame parser, UID and NDEF reading for your own cards, EM4100 125 kHz decoding, card library save and compare.
- `usb` — USB device listing on Linux, macOS and Windows, HID injection pattern detection from keystroke timing, new-device watch alerts, autorun file scanner.
- `ble` — BLE advertisement parsing, device listing through `hcitool` when present, demo advertisement otherwise.
- `netwatch` — ARP table analysis: one MAC claiming several IPs, gateway MAC change detection, new host listing. This is the counter to network implants, not an implant.
- `ir` — Flipper `.ir` file parsing, NEC, Samsung and RC5 timing decoding.
- `stats` — passive WiFi statistics from your own scan history: unique SSIDs, channel use, encryption grades.

Reports: `--report out.json` or `--report out.md` on doctor, sdr, wifi, usb and netwatch.

## Hardware

| Module | Part | Approx price |
| --- | --- | --- |
| sdr | RTL-SDR Blog V4 dongle + antenna | 35-45 EUR |
| wifi | WiFi adapter with monitor mode, Alfa AWUS036ACH class | 45-70 EUR |
| nfc | PN532 NFC module, UART mode | 8-15 EUR |
| rfid | RDM6300 125 kHz reader | 5-10 EUR |
| ble | Bluetooth 4.0+ adapter, built-in is fine | 0-15 EUR |
| ir | TSOP38238 IR receiver, or Flipper .ir files | 1-5 EUR |

Prices are rough European retail ranges, check before buying. A minimal start is the PN532 plus RDM6300 for under 25 EUR, or an RTL-SDR if radio is your thing.

## What it deliberately does not do

No evil twin, no deauthentication, no jamming, no payload injection, no card cloning or emulation, no handshake capture or cracking, no credential theft. This is the defensive and lab side of the hardware world: detect, analyze, understand your own gear.

## Limits

- SDR needs the `rtl-sdr` command line tools installed separately; without them you get demo mode. OOK decoding works on pulse timings and simple sample streams, it is not a full demodulator for every modulation.
- WiFi scan quality depends on your adapter and OS permissions. Rogue detection is a heuristic: mesh systems and band steering legitimately share an SSID across BSSIDs, so a finding means "look closer", not proof.
- NFC and RFID readers are parsed at protocol level; live serial reading depends on your wiring and module firmware mode. Test with your own cards.
- BLE live scanning needs `hcitool` on Linux; advertisement parsing itself is platform independent.
- ARP findings can have innocent causes: proxies, virtual machines, failover setups.
- IR decoding covers NEC family and RC5 timings; other protocols show up as raw data.

## Tests

```
python3 tests/test_arsenal.py
```

37 tests, no network, no hardware: nmcli and iw parsers, rogue detection, encryption grades, OOK decoding, NDEF, EM4100, PN532 frames, HID timing, ARP spoof logic, BLE parsing, IR decoding, USB parsers, autorun scan, card library, stats, doctor and demo modes.
