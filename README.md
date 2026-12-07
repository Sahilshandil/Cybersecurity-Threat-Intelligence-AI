# Cybersecurity Threat Intelligence AI

## 1. Project Overview
Cybersecurity Threat Intelligence AI is an AI-assisted web application developed using Python and Streamlit. It analyzes cybersecurity threat reports and identifies important indicators of compromise (IOCs).

## 2. Objectives
- Analyze cybersecurity threat reports.
- Identify suspicious IP addresses, domains and URLs.
- Detect possible phishing-related techniques.
- Calculate threat risk scores.
- Classify threats based on severity.
- Maintain analysis history.
- Generate downloadable threat analysis reports.

## 3. Technologies Used
- Python
- Streamlit
- SQLite Database
- Pandas
- Regular Expressions (Regex)
- Data Visualization

## 4. Main Features
1. Threat Report Analyzer
2. IOC Extraction
3. Threat Risk Assessment
4. MITRE ATT&CK Technique Mapping
5. Analysis History
6. Risk Score Dashboard
7. Severity Statistics
8. Downloadable Analysis Reports

## 5. Project Structure

Cybersecurity_Threat_Intelligence_AI/
│
├── app.py
├── app_backup.py
├── requirements.txt
├── README.md
├── threat_intelligence.db
│
└── src/
    ├── analyzer.py
    ├── database.py
    ├── knowledge_base.py
    ├── risk_engine.py
    └── technique_mapper.py

## 6. How to Run the Project

1. Install Python.
2. Install dependencies using:
   pip install -r requirements.txt
3. Run the application:
   streamlit run app.py
4. Open the local URL displayed in the terminal.

## 7. Conclusion
This project demonstrates how Python-based automation and threat intelligence techniques can help analyze cybersecurity reports, identify suspicious indicators and assess potential security risks.

## 8. Disclaimer
This application is developed for educational and project demonstration purposes. Its results are preliminary and should not be treated as a substitute for professional security investigation.

## 9. Implementation Note

The application uses rule-based keyword matching,
regular expressions and predefined risk scoring
to perform educational threat analysis.
It does not perform live threat intelligence
verification.