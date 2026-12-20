import streamlit as st
import joblib
from MAIN import QUESTIONS, FEATURES, MODEL_FILE, analyse, build_report
from windows_scanner import scan_windows
from android_scanner import scan_android

st.set_page_config(page_title="Personal Security Risk Analyzer", page_icon="🔐", layout="wide")
st.title("🔐 Personal Security Risk Analyzer")
st.caption("Local security awareness assessment and read-only device checks")
st.info("This application checks only devices you own or are authorized to assess. It does not collect passwords or silently change device settings.")

assessment_tab, windows_tab, android_tab, guide_tab = st.tabs([
    "Questionnaire Assessment", "Windows Scan", "Android Scan", "Setup Guide"
])

with assessment_tab:
    st.subheader("Personal Security Assessment")
    st.write("Complete the existing 16-question assessment. Your original Linear Regression model is used for this section.")
    if not MODEL_FILE.exists():
        st.error(f"Model file not found: {MODEL_FILE}. Restore models/risk_model.joblib from your project.")
    else:
        model = joblib.load(MODEL_FILE)
        answers = {}
        with st.form("security_form"):
            for q in FEATURES:
                info = QUESTIONS[q]
                selected = st.radio(info["text"], list(info["options"].keys()), key=f"assessment_{q}")
                answers[q] = info["options"][selected]
            submitted = st.form_submit_button("Analyze My Answers", type="primary")
        if submitted:
            score, level, vulnerability, weak = analyse(answers, model)
            c1, c2 = st.columns(2)
            c1.metric("Questionnaire Risk Score", f"{score:.1f}/100")
            c2.metric("Risk Level", level)
            st.progress(int(max(0, min(100, score))))
            st.subheader("Security Area Analysis")
            st.bar_chart({area: round(value * 100, 1) for area, value in vulnerability.items()})
            if weak:
                st.subheader("Priority Areas")
                for area in weak:
                    st.warning(area)
            else:
                st.success("No weak areas identified by this questionnaire.")
            st.download_button("Download Questionnaire Report", build_report(score, level, vulnerability, weak),
                               file_name="questionnaire_security_report.txt")


def show_scan(findings, device_name):
    st.subheader(f"{device_name} Scan Results")
    if not findings:
        st.warning("No results were returned.")
        return
    tested = [x for x in findings if x["status"] in {"Pass", "Risk", "Warning", "Info"}]
    risk_score = round(sum(x.get("severity", 0) for x in tested) / max(1, len(tested)), 1)
    risk_score = min(100, risk_score)
    risks = sum(x["status"] == "Risk" for x in findings)
    warnings = sum(x["status"] == "Warning" for x in findings)
    not_tested = sum(x["status"] == "Not Tested" for x in findings)
    a, b, c, d = st.columns(4)
    a.metric("Estimated Device Risk", f"{risk_score}/100")
    b.metric("Risks", risks)
    c.metric("Warnings", warnings)
    d.metric("Not Tested", not_tested)
    st.caption("This is a simple rule-based indicator from the checks that ran; it is not a probability of being hacked.")
    for item in findings:
        status = item["status"]
        heading = f"{item['check']} — {status}"
        if status == "Risk":
            st.error(heading)
        elif status == "Warning":
            st.warning(heading)
        elif status == "Pass":
            st.success(heading)
        else:
            st.info(heading)
        st.write(item["detail"])
        if item.get("recommendation"):
            st.caption("Recommendation: " + item["recommendation"])
    report = [f"{device_name} SECURITY SCAN", "=" * 45, f"Estimated device risk: {risk_score}/100", ""]
    for item in findings:
        report += [f"{item['check']}: {item['status']}", item["detail"],
                   "Recommendation: " + item.get("recommendation", "Not available"), ""]
    st.download_button(f"Download {device_name} Report", "\n".join(report),
                       file_name=f"{device_name.lower().replace(' ', '_')}_report.txt")

with windows_tab:
    st.subheader("Windows Laptop Security Scan")
    st.write("Runs read-only checks for Defender, Firewall, BitLocker and the latest recorded Windows hotfix.")
    if st.button("Scan This Windows Computer", type="primary"):
        try:
            show_scan(scan_windows(), "Windows Laptop")
        except Exception as exc:
            st.error(f"Scan could not complete: {exc}")

with android_tab:
    st.subheader("Android Mobile Security Scan")
    st.write("Connect your Android phone to this Windows computer with USB debugging enabled and approve the computer's RSA prompt.")
    st.warning("ADB uses an authorized USB debugging connection. Turn USB debugging off again after scanning if you do not need it.")
    if st.button("Scan Connected Android Phone", type="primary"):
        try:
            show_scan(scan_android(), "Android Phone")
        except Exception as exc:
            st.error(f"Scan could not complete: {exc}")

with guide_tab:
    st.subheader("First-Time Setup")
    st.markdown("""
**1. Windows scan**
- Run this project on the Windows laptop you want to check.
- Some checks may return `Not Tested` if Windows edition or permissions do not expose the setting.

**2. Android scan**
- Install Android Platform Tools (ADB) on the Windows laptop and add the `platform-tools` folder to PATH.
- On the phone, enable Developer options, then USB debugging.
- Connect by USB, accept the RSA authorization prompt, then run `adb devices` in PowerShell. The device should show as `device`.
- Open this app and select **Scan Connected Android Phone**.
- Disable USB debugging after the scan if you do not need it.

**3. Start the website**
Run `pip install -r requirements.txt`, then `streamlit run APP.py` in this project folder.

**Limitations**
- Android permission inventory, Play Protect state and all installed-app risk are not fully assessed in this first version.
- The Android checks are best-effort because manufacturers and Android versions expose different information.
- The questionnaire's ML score and device scan indicator are shown separately; they are different assessments.
""")
