
from pathlib import Path
import pandas as pd
import joblib

# =====================================
# BASIC SETTINGS
# =====================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_FILE = BASE_DIR / "models" / "risk_model.joblib"
REPORT_DIR = BASE_DIR / "reports"

LOW_LIMIT = 35
HIGH_LIMIT = 65
WEAK_LIMIT = 0.5

# =====================================
# 1. QUESTIONS
# =====================================

QUESTIONS = {
    "q5": {
        "area": "Device Security",
        "text": "What type of screen lock do you mainly use?",
        "options": {
            "More than one of these": 3,
            "Fingerprint": 3,
            "PIN / Password": 2,
            "Face unlock": 2,
            "Pattern": 1,
            "No screen lock": 0
        }
    },

    "q6": {
        "area": "Software Security",
        "text": "How often do you install system/software updates?",
        "options": {
            "As soon as they are available": 3,
            "After some time": 2,
            "Only when phone reminds me": 1,
            "Rarely": 0,
            "I don't usually check for updates": 0
        }
    },

    "q7": {
        "area": "Software Security",
        "text": "Where do you usually download apps?",
        "options": {
            "Google Play Store / Apple App Store": 3,
            "Official website of the app": 2,
            "Recommended by someone I trust": 1,
            "Social media or messaging links": 0,
            "Third-party app stores": 0
        }
    },

    "q8": {
        "area": "Data Protection",
        "text": "Do you review app permissions before installing or using an app?",
        "options": {
            "Always": 3,
            "Often": 2,
            "Sometimes": 1,
            "Rarely": 0,
            "Never": 0
        }
    },

    "q9": {
        "area": "Data Protection",
        "text": "Do you check whether an app requests unnecessary permissions?",
        "options": {
            "Always": 3,
            "Often": 2,
            "Sometimes": 1,
            "Rarely": 0,
            "Never": 0
        }
    },

    "q10": {
        "area": "Software Security",
        "text": "Do you enable automatic app updates?",
        "options": {
            "Yes, always": 3,
            "Yes, for some apps": 2,
            "I update apps manually": 1,
            "I am not sure": 1
        }
    },

    "q11": {
        "area": "Authentication Security",
        "text": "Do you use two-factor authentication (2FA) for important accounts?",
        "options": {
            "Yes, for most important accounts": 3,
            "Yes, but only for some accounts": 2,
            "No, but I know what 2FA is": 1,
            "No, I am not familiar with 2FA": 0
        }
    },

    "q12": {
        "area": "Phishing Awareness",
        "text": "What do you do when you receive an unexpected message or link?",
        "options": {
            "I ignore or delete it": 3,
            "I verify through the official app or website": 3,
            "I check who sent it": 2,
            "I ask someone I trust": 1,
            "I open it if it looks genuine": 0
        }
    },

    "q13": {
        "area": "Network Security",
        "text": "How often do you connect to public Wi-Fi?",
        "options": {
            "Never": 3,
            "Rarely": 2,
            "Sometimes": 1,
            "Often": 0,
            "Very often": 0
        }
    },

    "q16": {
        "area": "Phishing Awareness",
        "text": "If someone claiming to be a bank employee asks for your OTP, what would you do?",
        "options": {
            "Refuse and contact the bank officially": 3,
            "Ask them why they need it": 1,
            "I'm not sure": 1,
            "Give it if they provide convincing details": 0
        }
    },

    "q17": {
        "area": "Safe Browsing Behavior",
        "text": "Do you check a website address before entering your password?",
        "options": {
            "Always": 3,
            "Often": 2,
            "Sometimes": 1,
            "Rarely": 0,
            "Never": 0,
            "I don't know what to check": 0
        }
    },

    "q19": {
        "area": "Phishing Awareness",
        "text": "You receive a message saying your bank account will be blocked. What would you do?",
        "options": {
            "Contact the bank through its official channel": 3,
            "Ignore/delete the message": 2,
            "Ask someone else": 1,
            "I'm not sure": 1,
            "Reply to the message": 0,
            "Click the link immediately": 0
        }
    },

    "q20": {
        "area": "Data Protection",
        "text": "An app requests unnecessary camera, microphone, contacts and location permissions. What would you do?",
        "options": {
            "Deny unnecessary permissions": 3,
            "Uninstall the application": 3,
            "Allow only necessary permissions": 2,
            "I'm not sure": 1,
            "Allow all permissions": 0
        }
    },

    "q21": {
        "area": "Phishing Awareness",
        "text": "An unknown WhatsApp number offers a prize and asks you to click a link. What would you do?",
        "options": {
            "Ignore/delete it": 3,
            "Verify through an official source": 2,
            "I'm not sure": 1,
            "Forward it to someone": 0,
            "Click the link": 0
        }
    },

    "q22": {
        "area": "Network Security",
        "text": "You are using public Wi-Fi and need to access your bank account. What would you do?",
        "options": {
            "Wait until I use a trusted network": 3,
            "Use it if Wi-Fi has a password": 1,
            "I'm not sure": 1,
            "Access it normally": 0
        }
    },

    "q23": {
        "area": "Safe Browsing Behavior",
        "text": "A pop-up says your phone has a virus and asks you to install an app. What would you do?",
        "options": {
            "Close it and check through a trusted source": 3,
            "Ask someone else for help": 1,
            "I'm not sure": 1,
            "Click the pop-up": 0,
            "Install the application": 0
        }
    }
}

FEATURES = list(QUESTIONS.keys())

# =====================================
# 2. SECURITY AREAS
# =====================================

AREAS = {
    "Device Security": {
        "likelihood": 0.60,
        "impact": 0.80,
        "threat": "Device theft and unauthorized access",
        "cia": "Confidentiality, Availability",
        "control": "Strong screen lock and device encryption",
        "recommendation": "Use a strong PIN, password or fingerprint lock."
    },

    "Software Security": {
        "likelihood": 0.70,
        "impact": 0.80,
        "threat": "Software vulnerabilities and malicious apps",
        "cia": "Integrity",
        "control": "Regular updates and trusted app sources",
        "recommendation": "Enable automatic updates and install apps from official stores."
    },

    "Authentication Security": {
        "likelihood": 0.80,
        "impact": 0.95,
        "threat": "Account takeover",
        "cia": "Confidentiality",
        "control": "Two-factor authentication",
        "recommendation": "Enable 2FA for email, banking and social media accounts."
    },

    "Network Security": {
        "likelihood": 0.60,
        "impact": 0.70,
        "threat": "Eavesdropping and rogue Wi-Fi networks",
        "cia": "Confidentiality, Integrity",
        "control": "Avoid untrusted networks",
        "recommendation": "Avoid banking on public Wi-Fi."
    },

    "Phishing Awareness": {
        "likelihood": 0.95,
        "impact": 0.85,
        "threat": "Phishing and social engineering",
        "cia": "Confidentiality",
        "control": "Verify senders and links",
        "recommendation": "Never share OTPs and verify messages through official channels."
    },

    "Data Protection": {
        "likelihood": 0.50,
        "impact": 0.90,
        "threat": "Data leakage through app permissions",
        "cia": "Confidentiality",
        "control": "Review and limit app permissions",
        "recommendation": "Deny permissions that an app does not need."
    },

    "Safe Browsing Behavior": {
        "likelihood": 0.70,
        "impact": 0.60,
        "threat": "Malicious websites and fake virus pop-ups",
        "cia": "Integrity",
        "control": "Check website addresses and avoid unknown downloads",
        "recommendation": "Check website addresses before entering passwords."
    }
}

# =====================================
# 3. RISK CALCULATION
# =====================================

def area_vulnerability(answers):

    vulnerability = {}

    for area in AREAS:

        scores = [
            answers[q]
            for q in FEATURES
            if QUESTIONS[q]["area"] == area
        ]

        if scores:
            average = sum(scores) / len(scores)
            vulnerability[area] = 1 - (average / 3)
        else:
            vulnerability[area] = 0

    return vulnerability


def risk_formula(answers):

    vulnerability = area_vulnerability(answers)

    total = 0
    total_weight = 0

    for area, value in vulnerability.items():

        weight = (
            AREAS[area]["likelihood"] *
            AREAS[area]["impact"]
        )

        total += weight * value
        total_weight += weight

    if total_weight == 0:
        return 0

    return (total / total_weight) * 100


def level_from_score(score):

    if score < LOW_LIMIT:
        return "Low"

    elif score < HIGH_LIMIT:
        return "Medium"

    return "High"


# =====================================
# 4. ANALYSE USER ANSWERS
# =====================================

def analyse(answers, model):

    # Make sure all required answers are present
    missing = [q for q in FEATURES if q not in answers]

    if missing:
        raise ValueError("Missing answers: " + ", ".join(missing))

    # Arrange answers in the same order used during training
    row = pd.DataFrame(
        [[answers[q] for q in FEATURES]],
        columns=FEATURES
    )

    # Predict risk score
    score = float(model.predict(row)[0])
    score = max(0, min(100, score))

    level = level_from_score(score)

    # Calculate area-wise vulnerability
    vulnerability = area_vulnerability(answers)

    # Find weak areas
    weak = [
        area for area, value in vulnerability.items()
        if value >= WEAK_LIMIT
    ]

    # Sort weak areas by priority
    weak.sort(
        key=lambda area:
        AREAS[area]["likelihood"] *
        AREAS[area]["impact"] *
        vulnerability[area],
        reverse=True
    )

    return score, level, vulnerability, weak


# =====================================
# 5. BUILD REPORT
# =====================================

def build_report(score, level, vulnerability, weak):

    lines = []

    lines.append("=" * 60)
    lines.append("PERSONAL SECURITY RISK ASSESSMENT REPORT")
    lines.append("=" * 60)

    lines.append(f"Security Risk Score : {score:.1f} / 100")
    lines.append(f"Risk Level          : {level}")

    lines.append("")
    lines.append("SECURITY AREA RESULTS")
    lines.append("-" * 60)

    for area, value in vulnerability.items():

        status = "WEAK" if area in weak else "GOOD"

        lines.append(
            f"{area}: {value * 100:.1f}% - {status}"
        )

    lines.append("")
    lines.append("WEAK AREAS AND RECOMMENDATIONS")
    lines.append("-" * 60)

    if not weak:
        lines.append("No weak areas found. Keep following safe practices.")

    for number, area in enumerate(weak, start=1):

        info = AREAS[area]

        lines.append(f"{number}. {area}")
        lines.append(f"Threat: {info['threat']}")
        lines.append(f"CIA: {info['cia']}")
        lines.append(f"Control: {info['control']}")
        lines.append(
            f"Recommendation: {info['recommendation']}"
        )
        lines.append("")

    lines.append("-" * 60)
    lines.append(
        "Note: This is an awareness tool, not a professional security audit."
    )

    return "\n".join(lines)


# =====================================
# 6. RUN MAIN FILE DIRECTLY
# =====================================

def main():

    if not MODEL_FILE.exists():
        print("Trained model not found!")
        print("First run: python train_model.py")
        return

    model = joblib.load(MODEL_FILE)

    print("\nPERSONAL SECURITY RISK ANALYZER")
    print("=" * 50)

    answers = {}

    for number, q in enumerate(FEATURES, start=1):

        info = QUESTIONS[q]

        print(f"\nQuestion {number}: {info['text']}")

        options = list(info["options"].items())

        for index, (option, score) in enumerate(options, start=1):
            print(f"{index}. {option}")

        while True:

            choice = input("Enter your choice: ").strip()

            if choice.isdigit() and 1 <= int(choice) <= len(options):
                answers[q] = options[int(choice) - 1][1]
                break

            print("Invalid choice. Try again.")

    score, level, vulnerability, weak = analyse(answers, model)

    report = build_report(score, level, vulnerability, weak)

    print("\n" + report)

    save = input("\nSave report? (y/n): ").lower()

    if save == "y":

        REPORT_DIR.mkdir(exist_ok=True)

        report_file = REPORT_DIR / "risk_report.txt"
        report_file.write_text(report, encoding="utf-8")

        print("Report saved successfully!")


if __name__ == "__main__":
    main()
