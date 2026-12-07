
def map_techniques(text):
    """
    Identify potential MITRE ATT&CK technique matches
    using simple keyword-based detection.
    """

    if not isinstance(text, str) or not text.strip():
        return []

    text_lower = text.lower()

    technique_rules = [
        {
            "keywords": [
                "phishing",
                "suspicious email",
                "malicious email",
                "email attachment"
            ],
            "id": "T1566",
            "name": "Phishing",
            "description": (
                "Potential phishing activity detected. "
                "Phishing may use deceptive messages "
                "to deliver malicious content or obtain information."
            )
        },
        {
            "keywords": [
                "powershell",
                "power shell"
            ],
            "id": "T1059.001",
            "name": "PowerShell",
            "description": (
                "PowerShell is mentioned in the report. "
                "It may be relevant to command and script execution."
            )
        },
        {
            "keywords": [
                "download",
                "file transfer",
                "downloaded file",
                "transferred file"
            ],
            "id": "T1105",
            "name": "Ingress Tool Transfer",
            "description": (
                "The report mentions file transfer or downloads. "
                "This may warrant investigation for tool transfer activity."
            )
        },
        {
            "keywords": [
                "ip address",
                "network connection",
                "outbound connection",
                "command and control"
            ],
            "id": "T1071",
            "name": "Application Layer Protocol",
            "description": (
                "Network communication is mentioned. "
                "Further evidence is required to confirm "
                "application-layer command and control activity."
            )
        },
        {
            "keywords": [
                "ransomware",
                "encrypted files",
                "file encryption"
            ],
            "id": "T1486",
            "name": "Data Encrypted for Impact",
            "description": (
                "The report mentions ransomware or file encryption. "
                "Investigate whether data encryption was used "
                "to affect system availability."
            )
        },
        {
            "keywords": [
                "brute force",
                "password guessing",
                "repeated login attempts"
            ],
            "id": "T1110",
            "name": "Brute Force",
            "description": (
                "Repeated authentication attempts are mentioned. "
                "This may indicate a brute-force technique."
            )
        }
    ]

    detected_techniques = []

    for rule in technique_rules:

        if any(
            keyword in text_lower
            for keyword in rule["keywords"]
        ):

            detected_techniques.append({
                "id": rule["id"],
                "name": rule["name"],
                "description": rule["description"]
            })

    return detected_techniques
