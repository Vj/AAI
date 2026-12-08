"""Small CWE -> OWASP Top 10 (2021) map. Extend as you meet new CWEs. Unknown CWE -> None (never guessed)."""

CWE_TO_OWASP_2021: dict[str, str] = {
    "CWE-22": "A01:2021 Broken Access Control",
    "CWE-284": "A01:2021 Broken Access Control",
    "CWE-285": "A01:2021 Broken Access Control",
    "CWE-352": "A01:2021 Broken Access Control",
    "CWE-639": "A01:2021 Broken Access Control",
    "CWE-862": "A01:2021 Broken Access Control",
    "CWE-863": "A01:2021 Broken Access Control",
    "CWE-259": "A02:2021 Cryptographic Failures",
    "CWE-311": "A02:2021 Cryptographic Failures",
    "CWE-319": "A02:2021 Cryptographic Failures",
    "CWE-321": "A02:2021 Cryptographic Failures",
    "CWE-326": "A02:2021 Cryptographic Failures",
    "CWE-327": "A02:2021 Cryptographic Failures",
    "CWE-328": "A02:2021 Cryptographic Failures",
    "CWE-598": "A02:2021 Cryptographic Failures",
    "CWE-79": "A03:2021 Injection",
    "CWE-89": "A03:2021 Injection",
    "CWE-77": "A03:2021 Injection",
    "CWE-78": "A03:2021 Injection",
    "CWE-94": "A03:2021 Injection",
    "CWE-917": "A03:2021 Injection",
    "CWE-611": "A05:2021 Security Misconfiguration",
    "CWE-16": "A05:2021 Security Misconfiguration",
    "CWE-693": "A05:2021 Security Misconfiguration",
    "CWE-1021": "A05:2021 Security Misconfiguration",
    "CWE-942": "A05:2021 Security Misconfiguration",
    "CWE-1104": "A06:2021 Vulnerable and Outdated Components",
    "CWE-287": "A07:2021 Identification and Authentication Failures",
    "CWE-307": "A07:2021 Identification and Authentication Failures",
    "CWE-384": "A07:2021 Identification and Authentication Failures",
    "CWE-613": "A07:2021 Identification and Authentication Failures",
    "CWE-798": "A07:2021 Identification and Authentication Failures",
    "CWE-502": "A08:2021 Software and Data Integrity Failures",
    "CWE-778": "A09:2021 Security Logging and Monitoring Failures",
    "CWE-918": "A10:2021 Server-Side Request Forgery",
}


def owasp_for(cwes: list[str] | None) -> str | None:
    for c in cwes or []:
        if c.upper() in CWE_TO_OWASP_2021:
            return CWE_TO_OWASP_2021[c.upper()]
    return None
