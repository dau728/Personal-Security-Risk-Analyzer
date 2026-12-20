"""Read-only Windows security scanner: 10 checks."""
import platform
import subprocess


def run_powershell(command, timeout=20):
    result = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
        capture_output=True, text=True, timeout=timeout,
        encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "PowerShell check failed")
    return result.stdout.strip()


def finding(area, check, status, detail, severity=0, recommendation=""):
    return {"area": area, "check": check, "status": status,
            "detail": detail, "severity": severity,
            "recommendation": recommendation}


def registry_value(path, name):
    return run_powershell(
        f"$v=(Get-ItemProperty -Path '{path}' -Name '{name}' -ErrorAction Stop).'{name}'; [string]$v"
    )


def scan_windows():
    if platform.system() != "Windows":
        return [finding("Windows Device", "Operating system", "Not Tested",
                        "Run this scanner on Windows.")]

    results = []

    # 1. Microsoft Defender real-time protection
    try:
        value = run_powershell("(Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled")
        ok = value.lower() == "true"
        results.append(finding("Device Security", "Microsoft Defender real-time protection",
            "Pass" if ok else "Risk", f"Real-time protection: {value}",
            0 if ok else 25, "Turn on Microsoft Defender real-time protection in Windows Security."))
    except Exception as e:
        results.append(finding("Device Security", "Microsoft Defender real-time protection", "Not Tested", str(e)))

    # 2. All Windows Firewall profiles
    try:
        value = run_powershell("(Get-NetFirewallProfile | Sort-Object Name | ForEach-Object {\"$($_.Name)=$($_.Enabled)\"}) -join '; '")
        states = [part.split('=')[-1].strip().lower() for part in value.split(';') if '=' in part]
        ok = len(states) == 3 and all(x == 'true' for x in states)
        results.append(finding("Network Security", "Windows Firewall profiles",
            "Pass" if ok else "Risk", value, 0 if ok else 25,
            "Enable Windows Firewall for Domain, Private and Public profiles."))
    except Exception as e:
        results.append(finding("Network Security", "Windows Firewall profiles", "Not Tested", str(e)))

    # 3. BitLocker system drive
    try:
        value = run_powershell("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus")
        ok = value.strip().lower() in {"on", "1"}
        results.append(finding("Data Protection", "BitLocker drive protection",
            "Pass" if ok else "Warning", f"Protection status: {value}",
            0 if ok else 12, "Enable device encryption if supported and keep the recovery key safe."))
    except Exception:
        results.append(finding("Data Protection", "BitLocker drive protection", "Not Tested",
            "BitLocker status unavailable; edition, permissions or hardware may limit this check."))

    # 4. Most recently recorded hotfix (indicator only)
    try:
        value = run_powershell("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn).ToString('yyyy-MM-dd')")
        from datetime import date, datetime
        installed = datetime.strptime(value, "%Y-%m-%d").date()
        days = max(0, (date.today() - installed).days)
        ok = days <= 90
        results.append(finding("Software Security", "Latest recorded Windows hotfix",
            "Pass" if ok else "Warning", f"Latest listed hotfix: {value} ({days} days ago). Indicator only.",
            0 if ok else 8, "Check Settings > Windows Update for available security updates."))
    except Exception as e:
        results.append(finding("Software Security", "Latest recorded Windows hotfix", "Not Tested", str(e)))

    # 5. User Account Control enabled
    try:
        value = registry_value(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
        ok = value.strip() == "1"
        results.append(finding("Authentication Security", "User Account Control (UAC)",
            "Pass" if ok else "Risk", f"EnableLUA: {value}", 0 if ok else 15,
            "Keep User Account Control enabled."))
    except Exception as e:
        results.append(finding("Authentication Security", "User Account Control (UAC)", "Not Tested", str(e)))

    # 6. UAC secure desktop
    try:
        value = registry_value(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "PromptOnSecureDesktop")
        ok = value.strip() == "1"
        results.append(finding("Authentication Security", "UAC Secure Desktop",
            "Pass" if ok else "Warning", f"PromptOnSecureDesktop: {value}",
            0 if ok else 5, "Keep secure desktop enabled for elevation prompts."))
    except Exception as e:
        results.append(finding("Authentication Security", "UAC Secure Desktop", "Not Tested", str(e)))

    # 7. Screen saver enabled
    try:
        value = registry_value(r"HKCU:\Control Panel\Desktop", "ScreenSaveActive")
        ok = value.strip() == "1"
        results.append(finding("Device Security", "Screen saver activation",
            "Pass" if ok else "Warning", f"ScreenSaveActive: {value}",
            0 if ok else 5, "Enable a screen saver or configure an appropriate automatic screen lock."))
    except Exception as e:
        results.append(finding("Device Security", "Screen saver activation", "Not Tested", str(e)))

    # 8. Require password on screen saver resume
    try:
        value = registry_value(r"HKCU:\Control Panel\Desktop", "ScreenSaverIsSecure")
        ok = value.strip() == "1"
        results.append(finding("Device Security", "Password on screen saver resume",
            "Pass" if ok else "Risk", f"ScreenSaverIsSecure: {value}",
            0 if ok else 10, "Enable 'On resume, display logon screen' in Screen Saver Settings."))
    except Exception as e:
        results.append(finding("Device Security", "Password on screen saver resume", "Not Tested", str(e)))

    # 9. Screen saver timeout (not the same as Windows sleep/sign-in timeout)
    try:
        value = registry_value(r"HKCU:\Control Panel\Desktop", "ScreenSaveTimeOut")
        seconds = int(value)
        ok = 1 <= seconds <= 900
        results.append(finding("Device Security", "Screen saver timeout",
            "Pass" if ok else "Warning", f"ScreenSaveTimeOut: {seconds} seconds",
            0 if ok else 5, "Set an automatic screen saver timeout of 15 minutes or less."))
    except Exception as e:
        results.append(finding("Device Security", "Screen saver timeout", "Not Tested", str(e)))

    # 10. Pending reboot indicator from common Windows update/component servicing keys
    try:
        value = run_powershell(
            "$p=@('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired',"
            "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'); "
            "$pending=$false; foreach($k in $p){if(Test-Path $k){$pending=$true}}; "
            "$sm=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue; "
            "if($sm){$pending=$true}; [string]$pending"
        )
        pending = value.strip().lower() == "true"
        results.append(finding("Software Security", "Windows pending restart",
            "Warning" if pending else "Pass",
            "Windows reports a pending restart." if pending else "No common pending-restart indicator detected.",
            5 if pending else 0,
            "Save your work and restart Windows to complete pending updates." if pending else "No action indicated."))
    except Exception as e:
        results.append(finding("Software Security", "Windows pending restart", "Not Tested", str(e)))

    return results
