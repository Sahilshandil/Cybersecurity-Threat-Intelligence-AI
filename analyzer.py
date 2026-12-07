
import re
import ipaddress


def extract_iocs(text):
    """Extract and validate common Indicators of Compromise."""

    iocs = {
        "ip_addresses": [],
        "domains": [],
        "urls": [],
        "emails": [],
        "md5": [],
        "sha1": [],
        "sha256": []
    }

    if not isinstance(text, str) or not text.strip():
        return iocs

    # Extract and validate IPv4 addresses
    ip_candidates = re.findall(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        text
    )

    for ip in ip_candidates:
        try:
            ipaddress.IPv4Address(ip)
            iocs["ip_addresses"].append(ip)
        except ipaddress.AddressValueError:
            pass

    # Extract URLs
    urls = re.findall(
        r"""https?://[^\s<>"']+""",
        text,
        re.IGNORECASE
    )

    for url in urls:
        cleaned_url = url.rstrip(".,;:!?)]}")
        if cleaned_url:
            iocs["urls"].append(cleaned_url)

    # Extract email addresses
    iocs["emails"] = re.findall(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        text
    )

    # Extract hashes
    iocs["sha256"] = re.findall(r"\b[a-fA-F0-9]{64}\b", text)
    iocs["sha1"] = re.findall(r"\b[a-fA-F0-9]{40}\b", text)
    iocs["md5"] = re.findall(r"\b[a-fA-F0-9]{32}\b", text)

    # Extract domains
    domains = re.findall(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b",
        text
    )

    for domain in domains:
        iocs["domains"].append(domain.lower())

    # Remove duplicate values
    for key in iocs:
        iocs[key] = list(dict.fromkeys(iocs[key]))

    return iocs
