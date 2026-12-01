"""
User-Agent signatures of security scanners and attack tools.

Matched as case-insensitive substrings. Deliberately NOT included:
curl, wget, python-requests, Go-http-client. They're used for plenty of
legitimate automation (health checks, integrations), so flagging them
would bury real alerts in noise. Behaviour (Step 4) is how we judge those.

Remember: any client can send any User-Agent. This list only catches
attackers who don't bother to hide, which is still a surprising number.
"""

SCANNER_USER_AGENTS: tuple[str, ...] = (
    "sqlmap",       # SQL injection
    "nikto",        # web server vulnerability scanner
    "nuclei",       # template-based vulnerability scanner
    "nmap",         # port scanner (its HTTP scripts)
    "masscan",      # mass port scanner
    "zgrab",        # internet-wide banner grabber
    "gobuster",     # directory / file brute forcing
    "dirbuster",
    "feroxbuster",
    "ffuf",
    "wfuzz",
    "wpscan",       # WordPress scanner
    "joomscan",
    "whatweb",      # technology fingerprinting
    "acunetix",     # commercial scanners
    "nessus",
    "openvas",
    "arachni",
    "w3af",
    "hydra",        # login brute forcer
)
