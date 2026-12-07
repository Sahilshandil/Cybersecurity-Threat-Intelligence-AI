
def calculate_risk_score(iocs):
    """
    Calculate an educational risk score based on
    the number of extracted Indicators of Compromise.
    """

    if not isinstance(iocs, dict):
        raise ValueError("IOCs must be provided as a dictionary.")

    weights = {
        "ip_addresses": 15,
        "domains": 10,
        "urls": 10,
        "emails": 5,
        "md5": 10,
        "sha1": 15,
        "sha256": 20
    }

    score = 0

    for key, weight in weights.items():

        values = iocs.get(key, [])

        if not isinstance(values, list):
            raise ValueError(
                f"Invalid IOC data for category: {key}"
            )

        score += len(set(values)) * weight

    # Maximum risk score
    score = min(score, 100)

    # Determine severity
    if score >= 81:
        severity = "Critical"

    elif score >= 61:
        severity = "High"

    elif score >= 31:
        severity = "Medium"

    else:
        severity = "Low"

    return score, severity
