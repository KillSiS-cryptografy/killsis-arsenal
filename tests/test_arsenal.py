#!/usr/bin/env python3
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import arsenal

CFG = arsenal.load_config()
PASSED = 0

def check(name, condition):
    global PASSED
    assert condition, name
    PASSED += 1
    print("ok", name)

def main():
    nmcli = "HomeNet:AA\\:BB\\:CC\\:00\\:00\\:01:6:82:WPA2:extra\nCafe:AA\\:BB\\:CC\\:00\\:00\\:02:11:50:--:extra"
    aps = arsenal.parse_nmcli(nmcli)
    check("nmcli parse", len(aps) == 2 and aps[0]["ssid"] == "HomeNet" and aps[0]["bssid"] == "AA:BB:CC:00:00:01" and aps[0]["channel"] == 6)
    iw = "BSS aa:bb:cc:00:00:01(on wlan0)\n\tsignal: -42.00 dBm\n\tSSID: HomeNet\n\tDS Parameter set: channel 6\n\tRSN:\t * Version: 1\nBSS aa:bb:cc:00:00:02(on wlan0)\n\tsignal: -80.00 dBm\n\tSSID: Open\n"
    aps2 = arsenal.parse_iw(iw)
    check("iw parse", len(aps2) == 2 and aps2[0]["security"] == "WPA2" and aps2[1]["security"] == "--")
    check("grade wpa3", arsenal.encryption_grade("WPA3")["grade"] == "A")
    check("grade wep", arsenal.encryption_grade("WEP")["grade"] == "F")
    check("grade open", arsenal.encryption_grade("--")["score"] == 0)
    rogue = arsenal.rogue_aps(arsenal.demo_aps(), CFG)
    check("rogue detection", any(r["ssid"] == "HomeNet" for r in rogue))
    check("channel congestion", any(c["channel"] == 6 and c["aps"] == 3 for c in arsenal.channel_congestion(arsenal.demo_aps())))
    pulses = []
    for bit in "10110010":
        if bit == "1":
            pulses.extend([1200, 300])
        else:
            pulses.extend([300, 1200])
    decoded = arsenal.ook_decode_pulses(pulses, CFG)
    check("ook decode", decoded["bits"] == "10110010" and decoded["value"] == 178)
    iq = [0.9] * 12 + [0.0] * 3 + [0.9] * 3 + [0.0] * 12
    check("iq pulses", arsenal.ook_from_iq(iq) == [12, 3, 3, 12])
    rows = arsenal.parse_rtl_power("2026-12-27, 10:00:00, 88000000, 89000000, 125000, 10, -60.0, -40.0, -70.0")
    check("rtl_power parse", len(rows) == 1 and rows[0]["db"][1] == -40.0)
    check("spectrum peaks", arsenal.spectrum_peaks(arsenal.demo_spectrum())[0]["db"] > -50)
    check("waterfall", "MHz" in arsenal.ascii_waterfall(arsenal.demo_spectrum()))
    ndef = arsenal.parse_ndef(bytes([0xD1, 0x01, 0x08, 0x55, 0x04]) + b"killsis")
    check("ndef uri", ndef[0]["payload"] == "https://killsis")
    ndef_text = arsenal.parse_ndef(bytes([0xD1, 0x01, 0x05, 0x54, 0x02]) + b"enhi")
    check("ndef text", ndef_text[0]["payload"] == "hi")
    em = arsenal.em4100_decode("0000000001")
    check("em4100 short", em["card_id"] == 1)
    frame_bits = "111111111"
    data = "0000000100000000000000000000000000000001"
    for row in range(10):
        chunk = data[row * 4:row * 4 + 4]
        frame_bits += chunk + str(chunk.count("1") % 2)
    frame_bits += "0000" + "0"
    frame_bits = frame_bits[:64].ljust(64, "0")
    em2 = arsenal.em4100_decode("{:016X}".format(int(frame_bits, 2)))
    check("em4100 frame", em2["header_ok"] is True)
    payload = bytes([0xD5, 0x4B, 0x01, 0x01, 0x00, 0x44, 0x00, 0x04, 0x04, 0xA3, 0xB2, 0xC1])
    frame = bytes([0, 0, 255, len(payload), (-len(payload)) & 255]) + payload + bytes([(-sum(payload)) & 255, 0])
    pn = arsenal.pn532_parse_frame(frame)
    check("pn532 frame", pn["ok"] and pn["uid"] == "04A3B2C1")
    check("pn532 bad", arsenal.pn532_parse_frame(b"\x00\x01\x02")["ok"] is False)
    hid_fast = arsenal.hid_timing_check([5] * 30, CFG)
    check("hid injection", hid_fast["suspicious"] is True)
    hid_human = arsenal.hid_timing_check([120, 90, 200, 80, 150], CFG)
    check("hid human", hid_human["suspicious"] is False)
    entries = arsenal.parse_arp("192.168.1.1 dev eth0 lladdr aa:bb:cc:00:00:01 REACHABLE\n192.168.1.50 dev eth0 lladdr aa:bb:cc:00:00:01 STALE")
    check("arp parse", len(entries) == 2)
    findings = arsenal.arp_spoof_check(entries, "192.168.1.1", "aa:bb:cc:00:00:99")
    check("arp spoof", len(findings) >= 2)
    check("new hosts", len(arsenal.new_hosts(entries, entries[:1])) == 1)
    ble = arsenal.ble_parse_advertisement(bytes([2, 1, 6, 8, 9]) + b"KillSiS" + bytes([3, 3, 0x0F, 0x18]))
    check("ble parse", any(f.get("value") == "KillSiS" for f in ble))
    check("hcitool parse", arsenal.parse_hcitool("AA:BB:CC:DD:EE:01 KillSiS")[0]["name"] == "KillSiS")
    ir_text = "name: Power\ntype: parsed\nprotocol: NEC\naddress: 04 00 00 00\ncommand: 08 00 00 00\nname: Raw1\ntype: raw\ndata: 9000 4500 560 560 560 1690"
    signals = arsenal.ir_parse_flipper(ir_text)
    check("ir flipper parse", len(signals) == 2 and signals[0]["protocol"] == "NEC" and signals[1]["raw"][0] == 9000)
    raw = [9000, 4500]
    value = 0x20DF10EF
    for i in range(32):
        raw.append(560)
        raw.append(1690 if (value >> i) & 1 else 560)
    raw.append(560)
    nec = arsenal.ir_decode_nec(raw)
    check("ir nec decode", nec["protocol"] == "NEC" and nec["bits"][:8] == "11110111")
    rc5_raw = [889, 889, 889, 889, 1778, 889, 889]
    check("ir rc5", arsenal.ir_decode_rc5(rc5_raw)["protocol"] == "RC5")
    usb = arsenal.parse_lsusb("Bus 001 Device 002: ID 0bda:2838 Realtek RTL2838")
    check("lsusb parse", usb[0]["vid"] == "0bda" and "Realtek" in usb[0]["name"])
    win = arsenal.parse_windows_usb("OK HID Keyboard USB\\VID_1234&PID_5678\\1")
    check("windows usb", win[0]["vid"] == "1234")
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "autorun.inf"), "w") as fh:
            fh.write("x")
        with open(os.path.join(tmp, "evil.exe"), "w") as fh:
            fh.write("x")
        check("autorun scan", len(arsenal.autorun_scan(tmp)) == 2)
        lib = os.path.join(tmp, "cards.json")
        arsenal.card_save(lib, {"uid": "04A3", "type": "NTAG"})
        check("card library", arsenal.card_library(lib)[0]["uid"] == "04A3")
        check("card compare", "type" in arsenal.card_compare({"uid": "1", "type": "A"}, {"uid": "1", "type": "B"}))
        report = os.path.join(tmp, "r.md")
        arsenal.write_report({"a": 1}, report)
        check("report md", os.path.exists(report))
    stats = arsenal.wifi_stats([{"aps": arsenal.demo_aps()}])
    check("wifi stats", stats["unique_ssids"] == 3 and stats["grades"]["F"] == 2)
    doc = arsenal.doctor(CFG)
    check("doctor modules", len(doc["modules"]) >= 8 and all("status" in m for m in doc["modules"]))
    check("demo modes", arsenal.demo_spectrum() and arsenal.ble_demo()["demo"] is True)
    print(str(PASSED) + " tests passed")
    return 0

if __name__ == "__main__":
    sys.exit(main())
