PERSONAL SECURITY RISK ANALYZER - LOCAL VERSION

PROJECT CONTENTS
- APP.py: Streamlit local website
- MAIN.py: existing 16-question assessment and Linear Regression inference
- MODEL TRAIN.py: existing model training script (not required if model file exists)
- windows_scanner.py: read-only Windows security checks
- android_scanner.py: read-only Android checks over authorized ADB USB connection
- models/risk_model.joblib: existing trained model

RUN ON WINDOWS
1. Open PowerShell in this project folder.
2. Install dependencies: python -m pip install -r requirements.txt
3. Start website: streamlit run APP.py
4. Browser opens at http://localhost:8501

ANDROID REQUIREMENTS
1. Install Android SDK Platform Tools (ADB) on the Windows laptop.
2. Add platform-tools to PATH.
3. Enable Developer options > USB debugging on your own Android phone.
4. Connect USB and approve the RSA authorization prompt.
5. Run: adb devices
6. The phone should appear with status 'device'.
7. Use the Android Scan tab in the local website.
8. Turn USB debugging off when finished.

SAFETY / LIMITATIONS
- Scans are read-only; no settings are changed.
- Do not scan devices you do not own or have permission to assess.
- No passwords are requested or collected.
- Not Tested means the setting could not be verified; it does NOT mean Pass.
- Device score is a simple rule-based indicator, not the probability of compromise.
- The existing questionnaire model remains separate from device scan findings.
- Android checks are best-effort. This initial version does not fully audit app permissions,
  Play Protect, malware, or all device security settings.
