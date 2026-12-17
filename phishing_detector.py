import os
import re
import csv
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

# Project folders
EMAIL_FOLDER = "/home/kali/phishing-lab/samples"
REPORT_FOLDER = "/home/kali/phishing-lab/reports"

# Create reports folder if it does not exist
os.makedirs(REPORT_FOLDER, exist_ok=True)


def analyse_email(filepath):

    # Read email file
    with open(filepath, "rb") as file:
        msg = BytesParser(policy=policy.default).parse(file)

    # Extract email headers
    sender = str(msg.get("From", "Not Found"))
    reply_to = str(msg.get("Reply-To", "Not Found"))

    return_path_header = msg.get("Return-Path")

    return_path = (
        str(return_path_header)
        if return_path_header else "Not Found"
    )

    subject = str(msg.get("Subject", "Not Found"))

    auth_results = msg.get_all("Authentication-Results", [])

    # Extract email addresses
    sender_email = parseaddr(sender)[1].lower()
    reply_email = parseaddr(reply_to)[1].lower()

    return_email = (
        parseaddr(str(return_path_header))[1].lower()
        if return_path_header else ""
    )

    # Extract domains
    sender_domain = (
        sender_email.split("@")[-1]
        if "@" in sender_email else ""
    )

    return_domain = (
        return_email.split("@")[-1]
        if "@" in return_email else ""
    )

    # Read authentication results
    auth_text = " ".join(
        str(x) for x in auth_results
    ).lower()

    spf = re.search(
        r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b",
        auth_text
    )

    dkim = re.search(
        r"\bdkim=(pass|fail|none|temperror|permerror)\b",
        auth_text
    )

    dmarc = re.search(
        r"\bdmarc=(pass|fail|none|bestguesspass)\b",
        auth_text
    )

    spf_result = spf.group(1).upper() if spf else "NOT FOUND"
    dkim_result = dkim.group(1).upper() if dkim else "NOT FOUND"
    dmarc_result = dmarc.group(1).upper() if dmarc else "NOT FOUND"

    # Identify suspicious indicators
    warnings = []

    # Check Sender and Reply-To
    if sender_email and reply_email and sender_email != reply_email:
        warnings.append(
            "Sender and Reply-To addresses are different"
        )

    # Check Return-Path
    return_mismatch = (
        bool(return_email)
        and bool(sender_domain)
        and return_domain != sender_domain
    )

    if return_mismatch:
        warnings.append(
            "Return-Path domain differs from sender domain"
        )

    elif not return_email:
        warnings.append("Return-Path header is missing")

    # Check SPF
    if spf_result in ["FAIL", "SOFTFAIL"]:
        warnings.append("SPF authentication issue")

    # Check DKIM
    if dkim_result == "FAIL":
        warnings.append("DKIM authentication failed")

    # Check DMARC
    if dmarc_result == "FAIL":
        warnings.append("DMARC authentication failed")

    # PHISHING RISK SCORING
    risk_score = 0

    # Sender and Reply-To mismatch
    if sender_email and reply_email and sender_email != reply_email:
        risk_score += 25

    # Return-Path mismatch
    if return_mismatch:
        risk_score += 20

    # SPF scoring
    if spf_result == "FAIL":
        risk_score += 20
    elif spf_result == "SOFTFAIL":
        risk_score += 10

    # DKIM scoring
    if dkim_result == "FAIL":
        risk_score += 15

    # DMARC scoring
    if dmarc_result == "FAIL":
        risk_score += 20

    # Check suspicious subject keywords
    suspicious_words = [
        "urgent",
        "suspended",
        "verify",
        "payment required",
        "immediately"
    ]

    if any(word in subject.lower() for word in suspicious_words):
        risk_score += 10

    # Maximum score is 100
    risk_score = min(risk_score, 100)

    # Risk classification
    if risk_score >= 60:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Display terminal report
    print("\n" + "=" * 55)
    print("EMAIL ANALYSIS REPORT")
    print("=" * 55)

    print("File:", os.path.basename(filepath))
    print("Sender:", sender)
    print("Reply-To:", reply_to)
    print("Return-Path:", return_path)
    print("Subject:", subject)

    print("\n--- Authentication Results ---")
    print("SPF:", spf_result)
    print("DKIM:", dkim_result)
    print("DMARC:", dmarc_result)

    print("\n--- Security Findings ---")

    if warnings:
        for warning in warnings:
            print("[WARNING]", warning)
    else:
        print("No suspicious indicators found by these checks.")

    print("\n--- PHISHING RISK ASSESSMENT ---")
    print("Risk Score:", risk_score, "/ 100")
    print("Risk Level:", risk_level)

    print("=" * 55)

    # Return results for TXT and CSV reports
    return {
        "File": os.path.basename(filepath),
        "Sender": sender,
        "Reply-To": reply_to,
        "Return-Path": return_path,
        "Subject": subject,
        "SPF": spf_result,
        "DKIM": dkim_result,
        "DMARC": dmarc_result,
        "Security Findings": (
            "; ".join(warnings) if warnings else "None"
        ),
        "Risk Score": risk_score,
        "Risk Level": risk_level
    }


# MAIN PROGRAM
print("\nSTARTING PHISHING EMAIL DETECTION")

results = []

for number in range(1, 4):

    filename = f"email{number}.eml"
    filepath = os.path.join(EMAIL_FOLDER, filename)

    if os.path.exists(filepath):

        try:
            result = analyse_email(filepath)
            results.append(result)

        except Exception as error:
            print(
                f"\n[ERROR] Could not analyse {filename}: {error}"
            )

    else:
        print(f"\n[ERROR] File not found: {filepath}")


# GENERATE TXT REPORT
txt_filename = os.path.join(
    REPORT_FOLDER,
    "phishing_report.txt"
)

if results:

    with open(txt_filename, "w", encoding="utf-8") as report:

        report.write("PHISHING EMAIL DETECTION REPORT\n")
        report.write("=" * 55 + "\n")

        for result in results:

            report.write("\n" + "=" * 55 + "\n")

            for key, value in result.items():
                report.write(f"{key}: {value}\n")


# GENERATE CSV REPORT
csv_filename = os.path.join(
    REPORT_FOLDER,
    "phishing_report.csv"
)

if results:

    with open(
        csv_filename,
        "w",
        newline="",
        encoding="utf-8"
    ) as csvfile:

        fieldnames = results[0].keys()

        writer = csv.DictWriter(
            csvfile,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(results)


# DISPLAY REPORT GENERATION STATUS
print("\nREPORT GENERATION")
print("=" * 55)

if results:

    print(
        "[SUCCESS] TXT report generated:",
        txt_filename
    )

    print(
        "[SUCCESS] CSV report generated:",
        csv_filename
    )

else:
    print(
        "[WARNING] No reports generated "
        "because no emails were analysed."
    )

print("\nEMAIL ANALYSIS COMPLETED")
