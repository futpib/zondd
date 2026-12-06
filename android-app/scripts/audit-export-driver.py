#!/usr/bin/env python3
"""Exercise Android's real document saver and verify the bytes it wrote."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

device, ctl = sys.argv[1:]
adb = [os.environ.get("ADB", "adb"), "-s", device]
verified = 0
seen = set()
next_report = time.monotonic() + 60

# The owning Rust test stops this helper if Flutter fails. Its APK build can
# consume most of the test time before either native save dialog appears.
while verified < 2:
    time.sleep(1)
    # UIAutomator enables accessibility while dumping. Restrict it to the
    # native saver so it cannot leave Flutter test semantics handles active.
    window = subprocess.run(adb + ["shell", "dumpsys", "window", "displays"], capture_output=True, text=True, timeout=10)
    focus = next((line.strip() for line in window.stdout.splitlines() if "mCurrentFocus=" in line), "no focused window")
    if time.monotonic() >= next_report:
        print(f"Waiting for Android audit saver ({verified}/2): {focus}", flush=True)
        next_report = time.monotonic() + 60
    # The Google APIs emulator's launcher can hang behind the test app and
    # cover DocumentsUI with an ANR dialog. Stop only that launcher; ANRs in
    # the app or document saver must still fail the test.
    if "Application Not Responding: com.google.android.apps.nexuslauncher}" in focus:
        print("Stopping unresponsive emulator launcher blocking the audit saver", flush=True)
        subprocess.run(adb + ["shell", "am", "force-stop", "com.google.android.apps.nexuslauncher"], check=True, timeout=10)
        continue
    if "documentsui" not in focus.lower():
        continue
    dumped = subprocess.run(adb + ["shell", "uiautomator", "dump", "/sdcard/zond-audit-window.xml"], capture_output=True, timeout=15)
    if dumped.returncode:
        continue
    xml = subprocess.run(adb + ["exec-out", "cat", "/sdcard/zond-audit-window.xml"], capture_output=True, timeout=10)
    try:
        nodes = list(ET.fromstring(xml.stdout).iter("node"))
    except ET.ParseError:
        continue
    # The folder listing can retain earlier exports after their files are removed.
    names = [n.get("text", "") for n in nodes if n.get("class") == "android.widget.EditText" and re.fullmatch(r"zond-audit-\d+\.json", n.get("text", ""))]
    saves = [n for n in nodes if (n.get("resource-id", "").endswith("action_menu_save") or (n.get("resource-id") == "android:id/button1" and n.get("text", "").upper() == "SAVE")) and n.get("enabled") == "true"]
    if not names or not saves or names[0] in seen:
        continue
    name = names[0]
    bounds = [int(v) for v in re.findall(r"\d+", saves[0].get("bounds", ""))]
    if len(bounds) != 4:
        continue
    subprocess.run(adb + ["shell", "input", "tap", str((bounds[0] + bounds[2]) // 2), str((bounds[1] + bounds[3]) // 2)], check=True, timeout=10)
    with tempfile.TemporaryDirectory(prefix="zond-audit-export-") as directory:
        target = Path(directory) / name
        for attempt in range(30):
            pulled = subprocess.run(adb + ["pull", f"/sdcard/Download/{name}", str(target)], capture_output=True, timeout=10)
            if pulled.returncode == 0 and target.exists() and target.stat().st_size:
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"Android did not save {name} in Downloads")
        bundle = json.loads(target.read_text())
        # This driver checks the saved bytes. The phone's independently stored
        # checkpoint and rollback checks are exercised by the Android test.
        result = subprocess.run([ctl, "--json", "verify-audit", str(target)], capture_output=True, text=True, check=True, timeout=15)
        report = json.loads(result.stdout)
        assert report["signed_decisions"] >= 1, report
        assert bundle["range"]["through"] == report["checkpoint"]["sequence"]
        print(f"Verified native Android export {name}, {report['signed_decisions']} device signatures", flush=True)
    subprocess.run(adb + ["shell", "rm", f"/sdcard/Download/{name}"], check=True, timeout=10)
    seen.add(name)
    verified += 1

subprocess.run(adb + ["shell", "rm", "-f", "/sdcard/zond-audit-window.xml"], timeout=10)
