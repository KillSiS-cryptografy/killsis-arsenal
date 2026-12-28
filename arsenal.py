#!/usr/bin/env python3
import argparse
import glob
import json
import math
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import time
from collections import Counter, defaultdict

DEFAULTS = {
    "thresholds": {
        "hid_fast_ms": 18,
        "hid_burst_keys": 12,
        "rogue_signal_jump_db": 25,
        "ook_short_us": 450,
        "ook_long_us": 1100,
        "new_device_alert": True
    },
    "parts": {
        "sdr": {"part": "RTL-SDR Blog V4 dongle + antenna", "price_eur": "35-45", "needs": "NEEDS ANTENNA"},
        "wifi": {"part": "WiFi adapter with monitor mode, Alfa AWUS036ACH class", "price_eur": "45-70", "needs": "NEEDS ADAPTER"},
        "nfc": {"part": "PN532 NFC module, UART mode", "price_eur": "8-15", "needs": "NEEDS ADAPTER"},
        "rfid": {"part": "RDM6300 125 kHz reader", "price_eur": "5-10", "needs": "NEEDS ADAPTER"},
        "ble": {"part": "Bluetooth 4.0+ adapter, built-in is fine", "price_eur": "0-15", "needs": "NEEDS ADAPTER"},
        "ir": {"part": "TSOP38238 IR receiver or Flipper .ir files", "price_eur": "1-5", "needs": "NEEDS ADAPTER"}
    },
    "tools": {
        "rtl_power": "rtl_power",
        "rtl_sdr": "rtl_sdr",
        "nmcli": "nmcli",
        "iw": "iw",
        "hcitool": "hcitool",
        "lsusb": "lsusb"
    },
    "library_file": "cards.json",
    "history_file": "wifi_history.json"
}

def deep_merge(base, extra):
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out

def load_config(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    candidates = [path] if path else ["config.json", os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")]
    for cand in candidates:
        if cand and os.path.exists(cand):
            with open(cand, "r", encoding="utf-8") as fh:
                return deep_merge(cfg, json.load(fh))
    return cfg

def run_cmd(args, timeout=20):
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return 1, "", str(exc)

def serial_ports():
    ports = []
    for pattern in ("/dev/ttyUSB*", "/dev/ttyACM*", "/dev/cu.usbserial*", "/dev/cu.usbmodem*"):
        ports.extend(sorted(glob.glob(pattern)))
    if platform.system() == "Windows":
        ports.extend(["COM" + str(i) for i in range(1, 17)])
    return ports

def usb_devices_raw(cfg):
    system = platform.system()
    if system == "Linux" and shutil.which(cfg["tools"]["lsusb"]):
        code, out, err = run_cmd([cfg["tools"]["lsusb"]])
        if code == 0:
            return parse_lsusb(out), "lsusb"
    if system == "Darwin":
        code, out, err = run_cmd(["system_profiler", "SPUSBDataType"])
        if code == 0:
            return parse_macos_usb(out), "system_profiler"
    if system == "Windows":
        code, out, err = run_cmd(["powershell", "-NoProfile", "-Command", "Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'USB*' | Format-Table -HideTableHeaders Status,Class,FriendlyName,InstanceId"])
        if code == 0:
            return parse_windows_usb(out), "powershell"
    return [], "none"

def parse_lsusb(text):
    devices = []
    for line in text.splitlines():
        m = re.match(r"Bus\s+(\d+)\s+Device\s+(\d+):\s+ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)", line.strip())
        if m:
            devices.append({"bus": m.group(1), "device": m.group(2), "vid": m.group(3).lower(), "pid": m.group(4).lower(), "name": m.group(5).strip() or "unknown"})
    return devices

def parse_macos_usb(text):
    devices = []
    current = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.endswith(":") and "Product ID" not in stripped and "Vendor ID" not in stripped:
            if current.get("name"):
                devices.append(current)
            current = {"name": stripped[:-1], "vid": "", "pid": ""}
        m = re.search(r"Product ID:\s*0x([0-9a-fA-F]+)", stripped)
        if m:
            current["pid"] = m.group(1).lower()
        m = re.search(r"Vendor ID:\s*0x([0-9a-fA-F]+)", stripped)
        if m:
            current["vid"] = m.group(1).lower()
    if current.get("name"):
        devices.append(current)
    return [d for d in devices if d.get("vid") or d.get("pid")]

def parse_windows_usb(text):
    devices = []
    for line in text.splitlines():
        m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", line)
        if m:
            name = re.sub(r"\s+", " ", line[:m.start()].strip())
            devices.append({"vid": m.group(1).lower(), "pid": m.group(2).lower(), "name": name or "unknown"})
    return devices

def doctor(cfg):
    tools = {}
    for name, binary in cfg["tools"].items():
        tools[name] = shutil.which(binary) or ""
    devices, source = usb_devices_raw(cfg)
    ports = serial_ports()
    modules = []
    def add(module, ready, detail):
        part = cfg["parts"].get(module, {})
        modules.append({"module": module, "status": "READY" if ready else part.get("needs", "NEEDS ADAPTER"), "detail": detail, "part": part.get("part", ""), "price_eur": part.get("price_eur", "")})
    add("sdr", bool(tools["rtl_power"] or tools["rtl_sdr"]), "rtl_power/rtl_sdr in PATH" if tools["rtl_power"] or tools["rtl_sdr"] else "rtl-sdr tools not found")
    add("wifi", bool(tools["nmcli"] or tools["iw"]), "nmcli/iw available" if tools["nmcli"] or tools["iw"] else "nmcli/iw not found")
    add("nfc", bool(ports), "serial ports: " + (", ".join(ports[:4]) if ports else "none"))
    add("rfid", bool(ports), "serial ports: " + (", ".join(ports[:4]) if ports else "none"))
    add("ble", bool(tools["hcitool"]), "hcitool available" if tools["hcitool"] else "hcitool not found, bleak optional")
    add("ir", True, "file analysis always works, receiver optional")
    modules.append({"module": "usb", "status": "READY" if devices else "READY", "detail": str(len(devices)) + " usb devices via " + source, "part": "", "price_eur": ""})
    modules.append({"module": "netwatch", "status": "READY", "detail": "arp table analysis, no hardware", "part": "", "price_eur": ""})
    return {"system": platform.system(), "tools": tools, "serial_ports": ports, "usb_count": len(devices), "modules": modules}

def parse_rtl_power(text):
    rows = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 7:
            continue
        try:
            low = float(parts[2]); high = float(parts[3]); step = float(parts[4])
            values = [float(v) for v in parts[6:] if v]
        except ValueError:
            continue
        rows.append({"low_hz": low, "high_hz": high, "step_hz": step, "db": values})
    return rows

def spectrum_peaks(rows, top=10):
    points = []
    for row in rows:
        for i, db in enumerate(row["db"]):
            points.append((row["low_hz"] + i * row["step_hz"], db))
    points.sort(key=lambda x: x[1], reverse=True)
    picked = []
    for freq, db in points:
        if all(abs(freq - p["freq_hz"]) > 200000 for p in picked):
            picked.append({"freq_hz": freq, "freq_mhz": round(freq / 1000000, 4), "db": db})
        if len(picked) >= top:
            break
    return picked

def ascii_waterfall(rows, width=64):
    chars = " .:-=+*#%@"
    lines = []
    all_db = [db for row in rows for db in row["db"]]
    if not all_db:
        return ""
    lo, hi = min(all_db), max(all_db)
    span = max(1.0, hi - lo)
    for row in rows:
        vals = row["db"]
        if not vals:
            continue
        bucket = max(1, len(vals) // width)
        line = ""
        for i in range(0, len(vals), bucket):
            chunk = vals[i:i + bucket]
            avg = sum(chunk) / len(chunk)
            idx = int((avg - lo) / span * (len(chars) - 1))
            line += chars[max(0, min(len(chars) - 1, idx))]
        lines.append("{:8.2f} MHz |{}".format(row["low_hz"] / 1000000, line[:width]))
    return "\n".join(lines)

def demo_spectrum():
    rows = []
    for sweep in range(4):
        values = []
        for i in range(128):
            base = -72 + 4 * math.sin(i / 9.0 + sweep)
            for center, height, width in ((30, 34, 3), (71, 26, 2), (104, 20, 4)):
                base += height * math.exp(-((i - center) ** 2) / (2 * width * width))
            values.append(round(base, 1))
        rows.append({"low_hz": 88000000, "high_hz": 108000000, "step_hz": 156250, "db": values})
    return rows

def ook_decode_pulses(pulses, cfg):
    short = cfg["thresholds"]["ook_short_us"]
    long_us = cfg["thresholds"]["ook_long_us"]
    bits = ""
    i = 0
    while i + 1 < len(pulses):
        high, low = pulses[i], pulses[i + 1]
        if high <= short and low >= long_us:
            bits += "0"
        elif high >= long_us and low <= short:
            bits += "1"
        elif high > 3000 or low > 3000:
            if bits:
                break
        i += 2
    value = int(bits, 2) if bits else 0
    return {"bits": bits, "value": value, "hex": hex(value) if bits else "0x0", "bit_count": len(bits)}

def ook_from_iq(samples, threshold=0.35):
    pulses = []
    state = None
    count = 0
    for sample in samples:
        level = 1 if abs(sample) >= threshold else 0
        if state is None:
            state, count = level, 1
        elif level == state:
            count += 1
        else:
            pulses.append(count)
            state, count = level, 1
    if count:
        pulses.append(count)
    return pulses

def iq_record_command(freq_hz, rate=2048000, gain=30, outfile="capture.iq"):
    return ["rtl_sdr", "-f", str(int(freq_hz)), "-s", str(rate), "-g", str(gain), outfile]

def split_nmcli_line(line):
    fields = []
    current = ""
    escaped = False
    for ch in line:
        if escaped:
            current += ch; escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append(current); current = ""
        else:
            current += ch
    fields.append(current)
    return fields

def parse_nmcli(text):
    aps = []
    for line in text.splitlines():
        if not line.strip():
            continue
        f = split_nmcli_line(line)
        if len(f) < 5:
            continue
        ssid, bssid, chan, signal, security = f[0], f[1], f[2], f[3], f[4]
        try:
            channel = int(chan)
        except ValueError:
            channel = 0
        try:
            sig = int(signal)
        except ValueError:
            sig = 0
        aps.append({"ssid": ssid, "bssid": bssid.upper(), "channel": channel, "signal": sig, "security": security.strip()})
    return aps

def parse_iw(text):
    aps = []
    current = None
    for line in text.splitlines():
        stripped = line.strip()
        m = re.match(r"BSS\s+([0-9a-fA-F:]{17})", stripped)
        if m:
            if current:
                aps.append(current)
            current = {"ssid": "", "bssid": m.group(1).upper(), "channel": 0, "signal": 0, "security": ""}
            continue
        if current is None:
            continue
        if stripped.startswith("SSID:"):
            current["ssid"] = stripped[5:].strip()
        elif stripped.startswith("signal:"):
            m2 = re.search(r"(-?\d+(?:\.\d+)?)", stripped)
            if m2:
                current["signal"] = int(float(m2.group(1)) + 100)
        elif "DS Parameter set: channel" in stripped:
            m2 = re.search(r"channel\s+(\d+)", stripped)
            if m2:
                current["channel"] = int(m2.group(1))
        elif stripped.startswith("RSN:"):
            current["security"] = "WPA2"
        elif stripped.startswith("WPA:"):
            current["security"] = current["security"] or "WPA"
        elif "Privacy" in stripped and not current["security"]:
            current["security"] = "WEP"
    if current:
        aps.append(current)
    for ap in aps:
        if not ap["security"]:
            ap["security"] = "--"
    return aps

def parse_netsh(text):
    aps = []
    current = {}
    for line in text.splitlines():
        stripped = line.strip()
        m = re.match(r"SSID\s+\d+\s*:\s*(.*)", stripped)
        if m:
            current = {"ssid": m.group(1).strip()}
            continue
        if stripped.startswith("Authentication"):
            current["security"] = stripped.split(":", 1)[1].strip()
        m = re.match(r"BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", stripped)
        if m:
            ap = {"ssid": current.get("ssid", ""), "bssid": m.group(1).upper(), "channel": 0, "signal": 0, "security": current.get("security", "")}
            aps.append(ap)
            current["last"] = ap
        elif stripped.startswith("Signal") and current.get("last"):
            m2 = re.search(r"(\d+)%", stripped)
            if m2:
                current["last"]["signal"] = int(m2.group(1))
        elif stripped.startswith("Channel") and current.get("last"):
            m2 = re.search(r"(\d+)", stripped)
            if m2:
                current["last"]["channel"] = int(m2.group(1))
    return aps

def encryption_grade(security):
    sec = (security or "").upper()
    if "WPA3" in sec:
        return {"grade": "A", "score": 95, "note": "WPA3"}
    if "WPA2" in sec and "WPA1" not in sec and "TKIP" not in sec:
        return {"grade": "B", "score": 80, "note": "WPA2"}
    if "WPA" in sec:
        return {"grade": "C", "score": 55, "note": "WPA legacy or mixed"}
    if "WEP" in sec:
        return {"grade": "F", "score": 5, "note": "WEP is broken"}
    if sec in ("", "--", "OPEN", "NONE"):
        return {"grade": "F", "score": 0, "note": "open network"}
    return {"grade": "C", "score": 50, "note": security}

def rogue_aps(aps, cfg):
    by_ssid = defaultdict(list)
    for ap in aps:
        if ap["ssid"]:
            by_ssid[ap["ssid"]].append(ap)
    findings = []
    for ssid, group in by_ssid.items():
        bssids = {ap["bssid"] for ap in group}
        secs = {encryption_grade(ap["security"])["grade"] for ap in group}
        if len(bssids) > 1 and len(secs) > 1:
            findings.append({"ssid": ssid, "reason": "same SSID, different BSSID and different security grade", "bssids": sorted(bssids), "grades": sorted(secs)})
        signals = [ap["signal"] for ap in group]
        if len(group) > 1 and signals and max(signals) - min(signals) >= cfg["thresholds"]["rogue_signal_jump_db"] and len(secs) > 1:
            findings.append({"ssid": ssid, "reason": "signal jump with weaker security twin", "bssids": sorted(bssids), "grades": sorted(secs)})
    return findings

def channel_congestion(aps):
    counts = Counter(ap["channel"] for ap in aps if ap["channel"])
    lines = []
    for channel in sorted(counts):
        lines.append({"channel": channel, "aps": counts[channel], "bar": "#" * counts[channel]})
    return lines

def wifi_scan(cfg):
    if shutil.which(cfg["tools"]["nmcli"]):
        code, out, err = run_cmd([cfg["tools"]["nmcli"], "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"], timeout=30)
        if code == 0 and out.strip():
            return parse_nmcli(out), "nmcli"
    if shutil.which(cfg["tools"]["iw"]):
        code, out, err = run_cmd([cfg["tools"]["iw"], "dev"], timeout=10)
        iface = ""
        m = re.search(r"Interface\s+(\S+)", out)
        if m:
            iface = m.group(1)
        if iface:
            code, out, err = run_cmd([cfg["tools"]["iw"], "dev", iface, "scan"], timeout=30)
            if code == 0 and out.strip():
                return parse_iw(out), "iw"
    if platform.system() == "Windows":
        code, out, err = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=30)
        if code == 0 and out.strip():
            return parse_netsh(out), "netsh"
    return [], "none"

def demo_aps():
    return [
        {"ssid": "HomeNet", "bssid": "AA:BB:CC:00:00:01", "channel": 6, "signal": 82, "security": "WPA2"},
        {"ssid": "HomeNet", "bssid": "AA:BB:CC:00:00:99", "channel": 6, "signal": 95, "security": "--"},
        {"ssid": "Neighbor", "bssid": "AA:BB:CC:00:00:02", "channel": 6, "signal": 55, "security": "WPA3"},
        {"ssid": "OldRouter", "bssid": "AA:BB:CC:00:00:03", "channel": 11, "signal": 40, "security": "WEP"}
    ]

def wifi_report(aps, cfg):
    graded = []
    for ap in aps:
        item = dict(ap)
        item.update(encryption_grade(ap["security"]))
        graded.append(item)
    return {"aps": graded, "rogue": rogue_aps(aps, cfg), "channels": channel_congestion(aps)}

def monitor_mode_check(cfg):
    if platform.system() != "Linux":
        return {"supported": False, "detail": "monitor mode check is Linux only here"}
    if not shutil.which(cfg["tools"]["iw"]):
        return {"supported": False, "detail": "iw not found, NEEDS ADAPTER check unavailable"}
    code, out, err = run_cmd([cfg["tools"]["iw"], "list"], timeout=10)
    return {"supported": "monitor" in out.lower(), "detail": "iw list mentions monitor" if "monitor" in out.lower() else "adapter does not list monitor mode"}

def parse_arp(text):
    entries = []
    for line in text.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+.*?\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", line)
        if m:
            entries.append({"ip": m.group(1), "mac": m.group(2).lower()})
            continue
        m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})", line)
        if m:
            entries.append({"ip": m.group(1), "mac": m.group(2).lower()})
    return entries

def arp_table():
    if os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as fh:
            return parse_arp(fh.read())
    code, out, err = run_cmd(["arp", "-a"], timeout=10)
    return parse_arp(out) if code == 0 else []

def gateway_ip():
    if os.path.exists("/proc/net/route"):
        with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh.readlines()[1:]:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    raw = int(fields[2], 16)
                    return ".".join(str((raw >> (8 * i)) & 255) for i in range(4))
    return ""

def arp_spoof_check(entries, gateway="", known_gateway_mac=""):
    findings = []
    by_mac = defaultdict(list)
    for entry in entries:
        by_mac[entry["mac"]].append(entry["ip"])
    for mac, ips in by_mac.items():
        if len(set(ips)) > 1:
            findings.append({"type": "mac_shared", "mac": mac, "ips": sorted(set(ips)), "note": "one MAC claims several IPs, possible ARP spoof or proxy"})
    if gateway and known_gateway_mac:
        for entry in entries:
            if entry["ip"] == gateway and entry["mac"] != known_gateway_mac.lower():
                findings.append({"type": "gateway_mac_changed", "ip": gateway, "mac": entry["mac"], "expected": known_gateway_mac.lower()})
    return findings

def new_hosts(entries, known):
    known_set = {(k.get("ip", ""), k.get("mac", "").lower()) for k in known}
    return [e for e in entries if (e["ip"], e["mac"].lower()) not in known_set]

def parse_ndef(data):
    records = []
    i = 0
    while i < len(data):
        if i + 3 > len(data):
            break
        header = data[i]; i += 1
        tnf = header & 7
        type_len = data[i]; i += 1
        if header & 16:
            payload_len = data[i]; i += 1
        else:
            if i + 4 > len(data):
                break
            payload_len = struct.unpack(">I", data[i:i + 4])[0]; i += 4
        id_len = 0
        if header & 8:
            id_len = data[i]; i += 1
        rec_type = data[i:i + type_len].decode("utf-8", "ignore"); i += type_len
        i += id_len
        payload = data[i:i + payload_len]; i += payload_len
        text = ""
        if rec_type == "T" and payload:
            lang_len = payload[0] & 63
            text = payload[1 + lang_len:].decode("utf-8", "ignore")
        elif rec_type == "U" and payload:
            prefixes = ["", "http://www.", "https://www.", "http://", "https://"]
            idx = payload[0]
            text = (prefixes[idx] if idx < len(prefixes) else "") + payload[1:].decode("utf-8", "ignore")
        else:
            text = payload.decode("utf-8", "ignore")
        records.append({"tnf": tnf, "type": rec_type, "payload": text})
        if header & 64:
            break
    return records

def em4100_decode(raw):
    if isinstance(raw, str):
        cleaned = re.sub(r"[^0-9a-fA-F]", "", raw)
        value = int(cleaned, 16) if cleaned else 0
        bits = bin(value)[2:].zfill(len(cleaned) * 4)
    else:
        bits = "".join(str(b) for b in raw)
    if len(bits) >= 64:
        frame = bits[-64:]
        header_ok = frame[:9] == "111111111"
        data_bits = ""
        parity_ok = True
        for row in range(10):
            chunk = frame[9 + row * 5:9 + row * 5 + 5]
            if len(chunk) < 5:
                parity_ok = False
                break
            data_bits += chunk[:4]
            if chunk[:4].count("1") % 2 != int(chunk[4]):
                parity_ok = False
        card_id = int(data_bits, 2) if len(data_bits) == 40 else 0
        return {"header_ok": header_ok, "parity_ok": parity_ok, "customer": int(data_bits[:8], 2) if len(data_bits) >= 8 else 0, "card_id": card_id, "hex": "{:010X}".format(card_id)}
    value = int(bits, 2) if bits else 0
    return {"header_ok": False, "parity_ok": False, "customer": 0, "card_id": value, "hex": "{:010X}".format(value)}

def pn532_parse_frame(frame):
    if len(frame) < 7 or frame[0] != 0 or frame[1] != 0 or frame[2] != 255:
        return {"ok": False, "error": "bad preamble"}
    length = frame[3]
    if (length + frame[4]) & 255 != 0:
        return {"ok": False, "error": "bad length checksum"}
    payload = frame[5:5 + length]
    if len(payload) < length:
        return {"ok": False, "error": "short frame"}
    checksum = frame[5 + length] if len(frame) > 5 + length else 0
    if (sum(payload) + checksum) & 255 != 0:
        return {"ok": False, "error": "bad data checksum"}
    result = {"ok": True, "tfi": payload[0] if payload else 0, "command": payload[1] if len(payload) > 1 else 0, "data": payload[2:].hex() if len(payload) > 2 else ""}
    if len(payload) > 7 and payload[1] == 0x4B:
        uid_len = payload[7] if len(payload) > 7 else 0
        result["uid"] = payload[8:8 + uid_len].hex().upper()
        result["sak"] = payload[6] if len(payload) > 6 else 0
    return result

def card_library(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return []

def card_save(path, card):
    cards = card_library(path)
    cards = [c for c in cards if c.get("uid") != card.get("uid")]
    card = dict(card)
    card["seen"] = int(time.time())
    cards.append(card)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cards, fh, indent=1)
    return cards

def card_compare(a, b):
    keys = sorted(set(a) | set(b))
    return {k: {"a": a.get(k), "b": b.get(k)} for k in keys if a.get(k) != b.get(k)}

def hid_timing_check(intervals_ms, cfg):
    fast = cfg["thresholds"]["hid_fast_ms"]
    burst_needed = cfg["thresholds"]["hid_burst_keys"]
    burst = 0
    max_burst = 0
    for value in intervals_ms:
        if value <= fast:
            burst += 1
            max_burst = max(max_burst, burst)
        else:
            burst = 0
    suspicious = max_burst >= burst_needed
    avg = sum(intervals_ms) / len(intervals_ms) if intervals_ms else 0
    return {"suspicious": suspicious, "max_fast_burst": max_burst, "avg_ms": round(avg, 1), "note": "machine-speed typing burst, possible HID injection" if suspicious else "human-like timing"}

def autorun_scan(folder):
    findings = []
    names = {"autorun.inf", "desktop.ini", "thumbs.db"}
    risky_ext = {".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".lnk"}
    for root, dirs, files in os.walk(folder):
        for name in files:
            low = name.lower()
            path = os.path.join(root, name)
            if low in names:
                findings.append({"path": path, "reason": "autorun style file"})
            elif os.path.splitext(low)[1] in risky_ext and root == folder:
                findings.append({"path": path, "reason": "executable at drive root"})
    return findings

def ble_parse_advertisement(data):
    fields = []
    i = 0
    names = {1: "flags", 2: "uuid16_incomplete", 3: "uuid16", 6: "uuid128_incomplete", 7: "uuid128", 8: "name_short", 9: "name", 10: "tx_power", 255: "manufacturer"}
    while i < len(data):
        length = data[i]
        if length == 0 or i + 1 + length > len(data):
            break
        ad_type = data[i + 1]
        payload = data[i + 2:i + 1 + length]
        item = {"type": names.get(ad_type, hex(ad_type)), "raw": payload.hex()}
        if ad_type in (8, 9):
            item["value"] = payload.decode("utf-8", "ignore")
        elif ad_type in (2, 3):
            item["value"] = ["{:04x}".format(struct.unpack("<H", payload[j:j + 2])[0]) for j in range(0, len(payload) - 1, 2)]
        elif ad_type == 10 and payload:
            item["value"] = struct.unpack("b", payload[:1])[0]
        elif ad_type == 255 and len(payload) >= 2:
            item["company_id"] = struct.unpack("<H", payload[:2])[0]
        fields.append(item)
        i += 1 + length
    return fields

def parse_hcitool(text):
    devices = []
    for line in text.splitlines():
        m = re.search(r"([0-9A-Fa-f:]{17})\s+(.*)", line.strip())
        if m:
            devices.append({"address": m.group(1).upper(), "name": m.group(2).strip()})
    return devices

def ble_demo():
    raw = bytes([2, 1, 6, 8, 9]) + b"KillSiS" + bytes([3, 3, 0x0F, 0x18])
    return {"address": "AA:BB:CC:DD:EE:01", "fields": ble_parse_advertisement(raw), "demo": True}

def ir_parse_flipper(text):
    signals = []
    current = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = [p.strip() for p in line.split(":", 1)]
        if key == "name" and current:
            signals.append(current); current = {}
        current[key] = value
    if current:
        signals.append(current)
    for sig in signals:
        if "data" in sig:
            sig["raw"] = [int(x) for x in sig["data"].split() if x.isdigit()]
    return signals

def ir_decode_nec(raw):
    if len(raw) < 34:
        return {"protocol": "unknown", "bits": ""}
    bits = ""
    for i in range(2, min(len(raw) - 1, 66), 2):
        space = raw[i + 1] if i + 1 < len(raw) else 0
        bits += "1" if space > 1000 else "0"
    value = 0
    for i, bit in enumerate(bits[:32]):
        if bit == "1":
            value |= 1 << i
    address = value & 255
    command = (value >> 16) & 255
    protocol = "NEC"
    if raw and raw[0] > 8000:
        protocol = "NEC"
    elif raw and 4000 < raw[0] < 6000:
        protocol = "Samsung"
    return {"protocol": protocol, "bits": bits, "address": address, "command": command, "hex": hex(value)}

def ir_decode_rc5(raw):
    half = 889
    levels = []
    level = 1
    for duration in raw:
        steps = max(1, round(duration / half))
        levels.extend([level] * steps)
        level = 1 - level
    bits = ""
    for i in range(0, len(levels) - 1, 2):
        pair = (levels[i], levels[i + 1])
        if pair == (1, 0):
            bits += "1"
        elif pair == (0, 1):
            bits += "0"
    return {"protocol": "RC5", "bits": bits, "address": int(bits[3:8], 2) if len(bits) >= 8 else 0, "command": int(bits[8:14], 2) if len(bits) >= 14 else 0}

def wifi_stats(history):
    total_scans = len(history)
    ssids = Counter()
    channels = Counter()
    grades = Counter()
    for scan in history:
        for ap in scan.get("aps", []):
            ssids[ap.get("ssid", "")] += 1
            channels[ap.get("channel", 0)] += 1
            grades[encryption_grade(ap.get("security", ""))["grade"]] += 1
    return {"scans": total_scans, "unique_ssids": len([s for s in ssids if s]), "top_ssids": ssids.most_common(8), "channels": dict(channels), "grades": dict(grades)}

def save_history(path, report):
    history = []
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            history = json.load(fh)
    history.append({"time": int(time.time()), "aps": report.get("aps", [])})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(history[-100:], fh, indent=1)
    return history

def write_report(data, path):
    if path.endswith(".md"):
        lines = ["# killsis-arsenal report", "", "```json", json.dumps(data, indent=1, default=str), "```", ""]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, default=str)
    return path

def banner(cfg, module):
    part = cfg["parts"].get(module)
    if part:
        print("[{}] {} approx {} EUR".format(part["needs"], part["part"], part["price_eur"]))

def print_json(data):
    print(json.dumps(data, indent=1, default=str))

def cmd_doctor(cfg, args):
    data = doctor(cfg)
    for mod in data["modules"]:
        extra = ""
        if mod["part"]:
            extra = " | " + mod["part"] + " approx " + mod["price_eur"] + " EUR"
        print("{:<10} {:<15} {}{}".format(mod["module"], mod["status"], mod["detail"], extra))
    if args.report:
        write_report(data, args.report)
    return data

def cmd_sdr(cfg, args):
    banner(cfg, "sdr")
    if args.demo or not shutil.which(cfg["tools"]["rtl_power"]):
        if not args.demo:
            print("[demo] rtl_power not found, synthetic spectrum")
        rows = demo_spectrum()
    else:
        code, out, err = run_cmd([cfg["tools"]["rtl_power"], "-f", args.range, "-g", str(args.gain), "-i", "1", "-1"], timeout=60)
        rows = parse_rtl_power(out)
        if not rows:
            print("rtl_power failed: " + err.strip())
            rows = demo_spectrum()
            print("[demo] fallback synthetic spectrum")
    print(ascii_waterfall(rows))
    data = {"peaks": spectrum_peaks(rows), "record_command": " ".join(iq_record_command(args.freq, gain=args.gain))}
    print_json(data)
    if args.report:
        write_report(data, args.report)
    return data

def cmd_wifi(cfg, args):
    banner(cfg, "wifi")
    if args.demo:
        aps, source = demo_aps(), "demo"
        print("[demo] synthetic scan")
    else:
        aps, source = wifi_scan(cfg)
        if not aps:
            print("[demo] no scan tool result, synthetic scan")
            aps, source = demo_aps(), "demo"
    report = wifi_report(aps, cfg)
    report["source"] = source
    report["monitor_mode"] = monitor_mode_check(cfg)
    for ap in report["aps"]:
        print("{:<24} {} ch{:<3} sig{:<4} {} grade {}".format(ap["ssid"] or "(hidden)", ap["bssid"], ap["channel"], ap["signal"], ap["security"], ap["grade"]))
    for finding in report["rogue"]:
        print("ROGUE? " + json.dumps(finding))
    for ch in report["channels"]:
        print("channel {:<3} {}".format(ch["channel"], ch["bar"]))
    save_history(cfg["history_file"], report)
    if args.report:
        write_report(report, args.report)
    return report

def cmd_nfc(cfg, args):
    banner(cfg, "nfc")
    banner(cfg, "rfid")
    if args.demo:
        print("[demo] synthetic card read, no hardware touched")
        ndef = parse_ndef(bytes([0xD1, 0x01, 0x08, 0x55, 0x04]) + b"killsis")
        data = {"uid": "04A3B2C1", "type": "NTAG215 demo", "ndef": ndef, "em4100": em4100_decode("0000000001")}
        print_json(data)
        return data
    ports = serial_ports()
    if not ports:
        print("NEEDS ADAPTER: no serial port found, run with --demo to see the flow")
        return {"error": "no serial"}
    print("serial ports: " + ", ".join(ports))
    print("reader protocol parsers ready, open your PN532/RDM6300 stream and feed frames to the library functions")
    return {"ports": ports}

def cmd_usb(cfg, args):
    devices, source = usb_devices_raw(cfg)
    print("usb devices via " + source + ": " + str(len(devices)))
    for dev in devices:
        print("{}:{} {}".format(dev.get("vid", ""), dev.get("pid", ""), dev.get("name", "")))
    data = {"devices": devices, "source": source}
    if args.timing:
        intervals = [float(x) for x in args.timing.split(",") if x]
        data["hid"] = hid_timing_check(intervals, cfg)
        print_json(data["hid"])
    if args.autorun:
        data["autorun"] = autorun_scan(args.autorun)
        print_json(data["autorun"])
    if args.watch:
        known = {(d.get("vid"), d.get("pid")) for d in devices}
        print("watching usb, ctrl+c to stop")
        try:
            while True:
                time.sleep(3)
                now, _src = usb_devices_raw(cfg)
                for dev in now:
                    key = (dev.get("vid"), dev.get("pid"))
                    if key not in known:
                        print("NEW USB DEVICE " + json.dumps(dev))
                        known.add(key)
        except KeyboardInterrupt:
            pass
    if args.report:
        write_report(data, args.report)
    return data

def cmd_ble(cfg, args):
    banner(cfg, "ble")
    if args.demo or not shutil.which(cfg["tools"]["hcitool"]):
        if not args.demo:
            print("[demo] hcitool not found, synthetic advertisement")
        data = ble_demo()
        print_json(data)
        return data
    code, out, err = run_cmd([cfg["tools"]["hcitool"], "lescan", "--duplicates"], timeout=8)
    data = {"devices": parse_hcitool(out)}
    print_json(data)
    return data

def cmd_netwatch(cfg, args):
    if args.demo:
        entries = [{"ip": "192.168.1.1", "mac": "aa:bb:cc:00:00:01"}, {"ip": "192.168.1.50", "mac": "aa:bb:cc:00:00:01"}, {"ip": "192.168.1.23", "mac": "aa:bb:cc:00:00:23"}]
        gateway = "192.168.1.1"
        print("[demo] synthetic arp table")
    else:
        entries = arp_table()
        gateway = gateway_ip()
    data = {"gateway": gateway, "entries": entries, "findings": arp_spoof_check(entries, gateway, args.gateway_mac or "")}
    print_json(data)
    if args.report:
        write_report(data, args.report)
    return data

def cmd_ir(cfg, args):
    banner(cfg, "ir")
    if args.demo or not args.file:
        raw = [9000, 4500]
        value = 0x20DF10EF
        for i in range(32):
            raw.append(560)
            raw.append(1690 if (value >> i) & 1 else 560)
        raw.append(560)
        data = {"demo": True, "decoded": ir_decode_nec(raw)}
        print("[demo] synthetic NEC signal")
        print_json(data)
        return data
    with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
        signals = ir_parse_flipper(fh.read())
    out = []
    for sig in signals:
        item = {"name": sig.get("name", ""), "protocol": sig.get("protocol", ""), "address": sig.get("address", ""), "command": sig.get("command", "")}
        if sig.get("raw"):
            item["decoded"] = ir_decode_nec(sig["raw"])
        out.append(item)
    print_json(out)
    return out

def cmd_stats(cfg, args):
    history = []
    if os.path.exists(cfg["history_file"]):
        with open(cfg["history_file"], "r", encoding="utf-8") as fh:
            history = json.load(fh)
    if not history:
        history = [{"time": int(time.time()), "aps": demo_aps()}]
        print("[demo] no history yet, synthetic stats")
    data = wifi_stats(history)
    print("scans {} unique_ssids {}".format(data["scans"], data["unique_ssids"]))
    print("grades " + json.dumps(data["grades"]))
    print("channels " + json.dumps(data["channels"]))
    for ssid, count in data["top_ssids"]:
        print("{:<24} {}".format(ssid, "#" * count))
    return data

def menu(cfg):
    options = [
        ("doctor / hardware", lambda: cmd_doctor(cfg, argparse.Namespace(report=""))),
        ("sdr demo spectrum", lambda: cmd_sdr(cfg, argparse.Namespace(demo=True, range="88M:108M:125k", gain=30, freq=100000000, report=""))),
        ("wifi audit", lambda: cmd_wifi(cfg, argparse.Namespace(demo=False, report=""))),
        ("wifi demo", lambda: cmd_wifi(cfg, argparse.Namespace(demo=True, report=""))),
        ("nfc/rfid demo", lambda: cmd_nfc(cfg, argparse.Namespace(demo=True))),
        ("usb guard", lambda: cmd_usb(cfg, argparse.Namespace(timing="", autorun="", watch=False, report=""))),
        ("bluetooth demo", lambda: cmd_ble(cfg, argparse.Namespace(demo=True))),
        ("netwatch", lambda: cmd_netwatch(cfg, argparse.Namespace(demo=False, gateway_mac="", report=""))),
        ("ir demo", lambda: cmd_ir(cfg, argparse.Namespace(demo=True, file=""))),
        ("wifi stats", lambda: cmd_stats(cfg, argparse.Namespace()))
    ]
    while True:
        print("")
        print("killsis-arsenal")
        for i, item in enumerate(options, 1):
            print("{}. {}".format(i, item[0]))
        print("0. exit")
        choice = input("> ").strip()
        if choice == "0":
            return
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            options[int(choice) - 1][1]()
        else:
            print("invalid")

def main(argv=None):
    parser = argparse.ArgumentParser(prog="arsenal.py", description="killsis-arsenal defensive lab hardware toolkit")
    parser.add_argument("--config", default="")
    sub = parser.add_subparsers(dest="cmd")
    for name in ("doctor", "hardware"):
        p = sub.add_parser(name); p.add_argument("--report", default="")
    p = sub.add_parser("sdr"); p.add_argument("--demo", action="store_true"); p.add_argument("--range", default="88M:108M:125k"); p.add_argument("--gain", type=int, default=30); p.add_argument("--freq", type=float, default=100000000); p.add_argument("--report", default="")
    p = sub.add_parser("wifi"); p.add_argument("--demo", action="store_true"); p.add_argument("--report", default="")
    p = sub.add_parser("nfc"); p.add_argument("--demo", action="store_true")
    p = sub.add_parser("usb"); p.add_argument("--timing", default=""); p.add_argument("--autorun", default=""); p.add_argument("--watch", action="store_true"); p.add_argument("--report", default="")
    p = sub.add_parser("ble"); p.add_argument("--demo", action="store_true")
    p = sub.add_parser("netwatch"); p.add_argument("--demo", action="store_true"); p.add_argument("--gateway-mac", default=""); p.add_argument("--report", default="")
    p = sub.add_parser("ir"); p.add_argument("--demo", action="store_true"); p.add_argument("file", nargs="?", default="")
    sub.add_parser("stats")
    sub.add_parser("menu")
    args = parser.parse_args(argv)
    cfg = load_config(args.config or None)
    if args.cmd in ("doctor", "hardware"):
        cmd_doctor(cfg, args)
    elif args.cmd == "sdr":
        cmd_sdr(cfg, args)
    elif args.cmd == "wifi":
        cmd_wifi(cfg, args)
    elif args.cmd == "nfc":
        cmd_nfc(cfg, args)
    elif args.cmd == "usb":
        cmd_usb(cfg, args)
    elif args.cmd == "ble":
        cmd_ble(cfg, args)
    elif args.cmd == "netwatch":
        cmd_netwatch(cfg, args)
    elif args.cmd == "ir":
        cmd_ir(cfg, args)
    elif args.cmd == "stats":
        cmd_stats(cfg, args)
    elif args.cmd == "menu":
        menu(cfg)
    else:
        parser.print_help()
    return 0

if __name__ == "__main__":
    sys.exit(main())
