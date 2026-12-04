"""
WebShield Cookie Security Analyzer.

Inspects cookie security attributes without modifying cookies
or attempting to access authenticated sessions.
"""


def analyze_cookies(response):
    """
    Analyze Set-Cookie headers from a requests.Response object.

    Args:
        response: A requests.Response object.

    Returns:
        A list of structured security findings.
    """
    findings = []

    # getlist() is supported by urllib3's HTTPHeaderDict.
    # It preserves multiple Set-Cookie headers.
    raw_headers = response.raw.headers

    if hasattr(raw_headers, "getlist"):
        set_cookie_headers = raw_headers.getlist("Set-Cookie")
    else:
        # Fallback for response-like objects with ordinary dictionaries.
        set_cookie_headers = []

        for name, value in response.headers.items():
            if name.lower() == "set-cookie":
                set_cookie_headers.append(value)

    for cookie_header in set_cookie_headers:
        parts = [
            part.strip()
            for part in cookie_header.split(";")
        ]

        if not parts or "=" not in parts[0]:
            continue

        cookie_name = parts[0].split("=", 1)[0].strip()

        if not cookie_name:
            continue

        attributes = {}

        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                attributes[key.strip().lower()] = value.strip()
            else:
                attributes[part.strip().lower()] = True

        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site = attributes.get("samesite")

        if not secure:
            findings.append({
                "title": f"Cookie missing Secure flag: {cookie_name}",
                "severity": "Medium",
                "category": "Cookie Security",
                "description": (
                    "The cookie does not include the Secure attribute, "
                    "which restricts browser transmission to HTTPS."
                ),
                "recommendation": (
                    "Set the Secure attribute for cookies that should "
                    "only be transmitted over HTTPS."
                ),
                "evidence": (
                    f"Cookie '{cookie_name}' has no Secure attribute."
                ),
            })

        if not http_only:
            findings.append({
                "title": f"Cookie missing HttpOnly flag: {cookie_name}",
                "severity": "Medium",
                "category": "Cookie Security",
                "description": (
                    "The cookie does not include HttpOnly, so browser "
                    "JavaScript may be able to access it."
                ),
                "recommendation": (
                    "Set HttpOnly for session and other sensitive cookies "
                    "that do not need JavaScript access."
                ),
                "evidence": (
                    f"Cookie '{cookie_name}' has no HttpOnly attribute."
                ),
            })

        if not same_site:
            findings.append({
                "title": f"Cookie missing SameSite attribute: {cookie_name}",
                "severity": "Low",
                "category": "Cookie Security",
                "description": (
                    "The cookie does not explicitly declare a SameSite "
                    "policy to control cross-site cookie transmission."
                ),
                "recommendation": (
                    "Choose an appropriate SameSite policy, such as "
                    "Lax or Strict. Use None only when cross-site "
                    "transmission is required, together with Secure."
                ),
                "evidence": (
                    f"Cookie '{cookie_name}' has no SameSite attribute."
                ),
            })

        elif (
            isinstance(same_site, str)
            and same_site.lower() == "none"
            and not secure
        ):
            findings.append({
                "title": f"SameSite=None cookie missing Secure: {cookie_name}",
                "severity": "High",
                "category": "Cookie Security",
                "description": (
                    "The cookie declares SameSite=None without Secure. "
                    "Modern browsers generally require Secure for this "
                    "cross-site cookie configuration."
                ),
                "recommendation": (
                    "If cross-site use is required, configure both "
                    "SameSite=None and Secure. Otherwise, choose a "
                    "more restrictive SameSite policy."
                ),
                "evidence": (
                    f"Cookie '{cookie_name}' uses SameSite=None "
                    "without Secure."
                ),
            })

    return findings
