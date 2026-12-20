
"""Read-only Android security scanner using ADB."""

import os
import shutil
import subprocess

ADB_FALLBACK = r"C:\Users\User\Downloads\platform-tools-latest-windows\platform-tools\adb.exe"


def find_adb():
    adb_path = shutil.which("adb")

    if adb_path:
        return adb_path

    if os.path.isfile(ADB_FALLBACK):
        return ADB_FALLBACK

    return None


def adb(args, timeout=20):
    adb_path = find_adb()

    if not adb_path:
        raise RuntimeError("ADB not found. Check Android Platform Tools.")

    result = subprocess.run(
        [adb_path] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace"
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "ADB command failed")

    return result.stdout.strip()


def scan_android():

    if not find_adb():
        return [{
            "area": "Android Device",
            "check": "ADB connection",
            "status": "Not Tested",
            "detail": "ADB executable not found.",
            "severity": 0
        }]

    try:
        output = adb(["devices", "-l"])
        lines = output.splitlines()[1:]

        devices = []
        states = []

        for line in lines:
            parts = line.split()

            if len(parts) >= 2:
                states.append(f"{parts[0]}: {parts[1]}")

                if parts[1] == "device":
                    devices.append(parts[0])

        if not devices:
            detail = "; ".join(states) if states else "No device detected."

            return [{
                "area": "Android Device",
                "check": "ADB connection",
                "status": "Not Tested",
                "detail": f"No authorized phone found. ADB reports: {detail}",
                "severity": 0
            }]

    except Exception as exc:
        return [{
            "area": "Android Device",
            "check": "ADB connection",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        }]

    device = devices[0]
    findings = []

    def prop(name):
        return adb([
            "-s", device, "shell", "getprop", name
        ])

    # 1. Android version and security patch
    try:
        version = prop("ro.build.version.release") or "Unknown"
        patch = prop("ro.build.version.security_patch") or "Unknown"

        findings.append({
            "area": "Software Security",
            "check": "Android version and security patch",
            "status": "Pass" if patch != "Unknown" else "Warning",
            "detail": f"Android {version}; security patch: {patch}",
            "severity": 0 if patch != "Unknown" else 8,
            "recommendation": "Check Settings > About Phone > Security update."
        })

    except Exception as exc:
        findings.append({
            "area": "Software Security",
            "check": "Android version and security patch",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        })

    # 2. Device encryption
    try:
        state = prop("ro.crypto.state").lower()
        encrypted = state == "encrypted"

        findings.append({
            "area": "Data Protection",
            "check": "Device encryption",
            "status": "Pass" if encrypted else (
                "Warning" if state else "Not Tested"
            ),
            "detail": f"Encryption state: {state or 'Not reported'}",
            "severity": 10 if state and not encrypted else 0,
            "recommendation": "Check device encryption in Android security settings."
        })

    except Exception as exc:
        findings.append({
            "area": "Data Protection",
            "check": "Device encryption",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        })

    # 3. Screen lock indicator
    try:
        lock_type = adb([
            "-s", device, "shell", "settings",
            "get", "secure", "lockscreen.password_type"
        ])

        has_lock = lock_type not in ("", "null", "0", "-1")

        findings.append({
            "area": "Device Security",
            "check": "Screen lock indicator",
            "status": "Pass" if has_lock else "Not Tested",
            "detail": (
                f"Reported password type: {lock_type or 'Not available'}. "
                "Android versions may hide this value."
            ),
            "severity": 0,
            "recommendation": "Use a strong PIN, password or biometric screen lock."
        })

    except Exception as exc:
        findings.append({
            "area": "Device Security",
            "check": "Screen lock indicator",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        })

    # 4. Third-party application count
    try:
        packages = adb([
            "-s", device, "shell", "pm",
            "list", "packages", "-3"
        ])

        count = sum(
            1 for line in packages.splitlines()
            if line.startswith("package:")
        )

        findings.append({
            "area": "App Security",
            "check": "Third-party installed apps",
            "status": "Info",
            "detail": f"Found {count} third-party applications.",
            "severity": 0,
            "recommendation": "Review installed apps and their permissions."
        })

    except Exception as exc:
        findings.append({
            "area": "App Security",
            "check": "Third-party installed apps",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        })

    # 5. USB debugging status
    try:
        debugging = adb([
            "-s", device, "shell", "settings",
            "get", "global", "adb_enabled"
        ])

        findings.append({
            "area": "Device Security",
            "check": "USB debugging",
            "status": "Warning" if debugging == "1" else "Pass",
            "detail": f"USB debugging setting: {debugging}",
            "severity": 5 if debugging == "1" else 0,
            "recommendation": "Turn off USB debugging after scanning if it is not needed."
        })

    except Exception as exc:
        findings.append({
            "area": "Device Security",
            "check": "USB debugging",
            "status": "Not Tested",
            "detail": str(exc),
            "severity": 0
        })

    return findings
