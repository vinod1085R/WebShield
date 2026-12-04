"""
WebShield HTTP Security Header Analyzer.

This module evaluates common HTTP security headers.
It does not exploit vulnerabilities or modify the target website.
"""


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "High",
        "description": (
            "Content Security Policy (CSP) helps restrict the sources "
            "from which a browser can load content."
        ),
        "recommendation": (
            "Configure a Content-Security-Policy appropriate for your "
            "application. Start with a report-only policy before enforcing it."
        ),
    },
    "Strict-Transport-Security": {
        "severity": "High",
        "description": (
            "HTTP Strict Transport Security (HSTS) tells browsers to use "
            "HTTPS for future connections to the website."
        ),
        "recommendation": (
            "For an HTTPS website, configure an appropriate "
            "Strict-Transport-Security header."
        ),
    },
    "X-Content-Type-Options": {
        "severity": "Medium",
        "description": (
            "This header helps prevent browsers from interpreting content "
            "as a different MIME type."
        ),
        "recommendation": (
            "Set X-Content-Type-Options to nosniff."
        ),
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "description": (
            "This header provides legacy browser protection against "
            "some clickjacking attacks."
        ),
        "recommendation": (
            "Configure X-Frame-Options with DENY or SAMEORIGIN where "
            "appropriate, or use the CSP frame-ancestors directive."
        ),
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": (
            "Referrer Policy controls how much referrer information "
            "the browser sends with requests."
        ),
        "recommendation": (
            "Consider a policy such as strict-origin-when-cross-origin "
            "based on your application's privacy requirements."
        ),
    },
    "Permissions-Policy": {
        "severity": "Low",
        "description": (
            "Permissions Policy controls access to selected browser "
            "features, such as camera, microphone, and geolocation."
        ),
        "recommendation": (
            "Define a Permissions-Policy that disables browser features "
            "your application does not need."
        ),
    },
}


def analyze_security_headers(headers):
    """
    Analyze an HTTP response's headers.

    Args:
        headers: A mapping of HTTP header names to values.

    Returns:
        A list of findings for security headers that are missing.
    """
    normalized_headers = {
        str(name).lower(): str(value).strip()
        for name, value in headers.items()
    }

    findings = []

    for header_name, details in SECURITY_HEADERS.items():
        header_value = normalized_headers.get(header_name.lower(), "")

        if not header_value:
            findings.append({
                "title": f"Missing {header_name}",
                "severity": details["severity"],
                "category": "HTTP Security Headers",
                "description": details["description"],
                "recommendation": details["recommendation"],
                "evidence": (
                    f"The HTTP response did not include {header_name}."
                ),
            })
            continue

        # Check for a known weak or incorrect value.
        if (
            header_name == "X-Content-Type-Options"
            and header_value.lower() != "nosniff"
        ):
            findings.append({
                "title": "Incorrect X-Content-Type-Options",
                "severity": "Medium",
                "category": "HTTP Security Headers",
                "description": (
                    "The X-Content-Type-Options header is present, "
                    "but its value is not nosniff."
                ),
                "recommendation": (
                    "Set X-Content-Type-Options to nosniff."
                ),
                "evidence": (
                    f"Observed value: {header_value}"
                ),
            })

    return findings