
# Phishing Email Detection Tool

A Python-based cybersecurity project that analyses email headers, identifies suspicious phishing indicators, calculates risk scores, and generates automated security reports.

## Project Overview

The Phishing Email Detection Tool is designed to identify potentially suspicious email characteristics through basic email header analysis.

The tool examines:
- Sender address
- Reply-To address
- Return-Path
- Email subject
- SPF, DKIM and DMARC authentication results

It uses a rule-based risk scoring system to classify emails into three categories:

- HIGH Risk
- MEDIUM Risk
- LOW Risk

The tool also automatically generates TXT and CSV reports containing the analysis results.

## Project Objective

The main objective is to understand how phishing emails can be investigated using email header analysis and basic security indicators.

This project demonstrates practical knowledge of:

- Email header analysis
- Phishing detection indicators
- SPF, DKIM and DMARC
- Python scripting
- Regular expressions
- Basic security analysis
- Risk assessment and reporting

## Tools and Technologies Used

| Tool / Technology | Purpose |
|---|---|
| Python 3 | Develop the phishing email analysis script |
| Kali Linux | Cybersecurity testing environment |
| VMware | Run Kali Linux in a virtual machine |
| Python Email Parser | Read and extract email headers |
| Regular Expressions (Regex) | Identify SPF, DKIM and DMARC results |
| CSV Module | Generate structured analysis reports |
| Nano | Edit Python scripts and documentation |

## Detection Methodology

The tool follows these steps to analyse each email:

1. **Email Header Extraction:** Extracts Sender, Reply-To, Return-Path and Subject fields.
2. **Sender Verification:** Checks whether Sender and Reply-To addresses are different.
3. **Return-Path Analysis:** Checks whether the Return-Path domain differs from the sender domain or is missing.
4. **Email Authentication Analysis:** Reads SPF, DKIM and DMARC results from the existing Authentication-Results header.
5. **Suspicious Subject Detection:** Checks for suspicious keywords such as "Urgent" and "Account Suspended".
6. **Risk Scoring:** Assigns risk points based on detected warning signs.
7. **Risk Classification:** Classifies emails as HIGH, MEDIUM or LOW risk.
8. **Report Generation:** Generates TXT and CSV reports containing the analysis results.

## Risk Scoring System

The tool uses a rule-based scoring system to identify suspicious email characteristics.

| Security Indicator | Risk Points |
|---|---:|
| Sender and Reply-To addresses are different | +25 |
| Return-Path domain differs from sender domain | +20 |
| SPF FAIL | +20 |
| SPF SOFTFAIL | +10 |
| DKIM FAIL | +15 |
| DMARC FAIL | +20 |
| Suspicious subject keywords | +10 |

The total risk score is capped at 100.

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–29 | LOW Risk |
| 30–59 | MEDIUM Risk |
| 60–100 | HIGH Risk |

**Note:** This is an illustrative rule-based scoring model developed for this project. It is not an industry-standard phishing score. The tool reads authentication results from the email's existing Authentication-Results header rather than independently verifying SPF, DKIM or DMARC.

## Test Results

The tool was tested using three synthetic email samples.

| Email Sample | SPF | DKIM | DMARC | Risk Score | Classification |
|---|---|---|---|---:|---|
| Email 1 | FAIL | NONE | FAIL | 95 | HIGH |
| Email 2 | SOFTFAIL | NONE | FAIL | 65 | HIGH |
| Email 3 | PASS | PASS | PASS | 0 | LOW |

### Observations

- **Email 1:** Multiple suspicious indicators were detected, including a Sender and Reply-To mismatch and failed email authentication results.
- **Email 2:** The tool detected a Sender and Reply-To mismatch, missing Return-Path, SPF SOFTFAIL and DMARC FAIL.
- **Email 3:** SPF, DKIM and DMARC passed, and no major suspicious indicators were detected.

These results demonstrate how the tool identifies suspicious email characteristics using header analysis and rule-based risk scoring.

**Note:** A LOW risk classification does not guarantee that an email is safe.

## Project Folder Structure

```text
phishing-email-detection-tool/
│
├── samples/
│   ├── email1.eml
│   ├── email2.eml
│   └── email3.eml
│
├── reports/
│   ├── phishing_report.txt
│   └── phishing_report.csv
│
├── screenshots/
│
├── .gitignore
├── phishing_detector.py
└── README.md
```

### Folder Description

- **samples/** – Contains synthetic email files used for testing.
- **reports/** – Stores generated TXT and CSV analysis reports.
- **screenshots/** – Stores project screenshots and execution evidence.
- **phishing_detector.py** – Main Python script used to analyse emails.
- **README.md** – Project documentation.
- **.gitignore** – Excludes unnecessary and backup files from Git.

## Installation and Usage

### Prerequisites

- Python 3
- Kali Linux or another Linux environment
- Git (optional, for cloning the repository)

### Step 1: Clone the Repository

```bash
git clone https://github.com/rithika763/phishing-email-detection-tool.git
```

### Step 2: Navigate to the Project Directory

```bash
cd phishing-email-detection-tool
```

### Step 3: Run the Python Script

```bash
python3 phishing_detector.py
```

### Step 4: View Generated Reports

After execution, the tool automatically generates:

- `reports/phishing_report.txt`
- `reports/phishing_report.csv`

These reports contain the analysis results for the sample emails.

## Limitations

- The tool uses predefined rules and keywords to identify suspicious email characteristics.
- SPF, DKIM and DMARC results are read from the existing Authentication-Results email header. The tool does not independently verify these authentication mechanisms.
- The risk scoring system is a basic illustrative model and is not an industry-standard phishing detection score.
- The tool analyses email headers and selected subject keywords rather than performing advanced attachment or URL analysis.
- A LOW risk result does not guarantee that an email is safe.

## Future Improvements

Possible improvements for future versions include:

- URL analysis to identify suspicious links.
- Attachment analysis to detect potentially malicious files.
- Improved phishing detection using machine learning.
- Integration with threat intelligence sources.
- A graphical user interface (GUI).
- Automated analysis of emails received through a test mailbox.

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. All sample emails are synthetic and intended for controlled testing.
