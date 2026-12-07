
THREAT_KNOWLEDGE_BASE = [
    {
        "keyword": "phishing",
        "title": "Phishing Attack",
        "description": "A social engineering technique used to trick users into revealing sensitive information.",
        "severity": "High",
        "recommendation": "Educate users, verify suspicious messages, and use email security controls."
    },
    {
        "keyword": "malware",
        "title": "Malware Activity",
        "description": "Malicious software designed to disrupt, damage, or gain unauthorized access to systems.",
        "severity": "High",
        "recommendation": "Isolate suspicious systems and perform security analysis."
    },
    {
        "keyword": "ransomware",
        "title": "Ransomware Threat",
        "description": "Malicious software that can prevent access to data and demand payment.",
        "severity": "Critical",
        "recommendation": "Maintain offline backups, isolate affected systems, and follow incident response procedures."
    },
    {
        "keyword": "credential",
        "title": "Credential Theft",
        "description": "Attempts to obtain usernames, passwords, or other authentication information.",
        "severity": "High",
        "recommendation": "Use strong authentication, MFA, and monitor suspicious login activity."
    },
    {
        "keyword": "command",
        "title": "Command Execution Activity",
        "description": "Activity involving execution of commands or scripts on a system.",
        "severity": "Medium",
        "recommendation": "Review process activity and apply endpoint monitoring and access controls."
    },
    {
        "keyword": "brute force",
        "title": "Brute Force Activity",
        "description": "Repeated authentication attempts that may indicate attempts to guess credentials.",
        "severity": "High",
        "recommendation": "Enable MFA, monitor failed logins, and apply account protection controls."
    },
    {
        "keyword": "suspicious login",
        "title": "Suspicious Login Activity",
        "description": "Login activity that may require investigation due to unusual behavior.",
        "severity": "Medium",
        "recommendation": "Review authentication logs and verify the login with the account owner."
    }
]


def search_knowledge_base(text):
    """Search the local threat knowledge base using keyword matching."""

    if not isinstance(text, str) or not text.strip():
        return []

    text_lower = text.lower()
    results = []

    for item in THREAT_KNOWLEDGE_BASE:
        if item["keyword"].lower() in text_lower:
            results.append(item.copy())

    return results
