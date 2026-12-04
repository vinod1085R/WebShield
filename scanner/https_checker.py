"""
WebShield HTTPS and TLS configuration checker.

Checks HTTPS availability, TLS certificate verification,
and HTTP-to-HTTPS redirects.

Failed or inconclusive checks are not automatically reported
as confirmed security findings.
"""

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit

import requests


TIMEOUT_SECONDS = 8
MAX_REDIRECTS = 5

USER_AGENT = "WebShield-Security-Checker/1.0"


def validate_public_url(url):
    """
    Validate a URL and ensure its hostname resolves only
    to globally routable IP addresses.
    """

    try:
        parsed = urlsplit(url)

        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("Invalid or unsupported URL.")

        port = parsed.port

        if port is not None and port not in (80, 443):
            raise ValueError("Only ports 80 and 443 are supported.")

        hostname = parsed.hostname

        if hostname.lower() == "localhost" or "." not in hostname:
            raise ValueError("Local hostnames are not allowed.")

        addresses = socket.getaddrinfo(
            hostname,
            port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )

        if not addresses:
            raise ValueError("Hostname could not be resolved.")

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0].split("%")[0])

            if not ip.is_global:
                raise ValueError(
                    "Private or reserved network destinations are blocked."
                )

        return url

    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved.") from exc


def safe_get(session, url):
    """
    Perform a request while validating every redirect destination.

    Automatic redirect handling is disabled so each destination
    can be checked before another request is made.
    """

    current_url = validate_public_url(url)

    for _ in range(MAX_REDIRECTS + 1):

        response = session.get(
            current_url,
            timeout=TIMEOUT_SECONDS,
            allow_redirects=False,
            verify=True,
            stream=True,
        )

        if response.status_code not in (301, 302, 303, 307, 308):
            return response

        location = response.headers.get("Location")

        if not location:
            return response

        next_url = requests.compat.urljoin(current_url, location)

        response.close()

        current_url = validate_public_url(next_url)

    raise requests.exceptions.TooManyRedirects(
        "Maximum redirect limit reached."
    )


def check_https(target_url):
    """
    Check HTTPS availability, certificate verification,
    and HTTP-to-HTTPS redirection.
    """

    result = {
        "https_supported": None,
        "certificate_valid": None,
        "http_redirects_to_https": None,
        "final_url": None,
        "findings": [],
        "errors": [],
        "checks": {
            "https": "not_tested",
            "certificate": "not_tested",
            "http_redirect": "not_tested",
        },
    }

    if not isinstance(target_url, str) or not target_url.strip():
        result["errors"].append("A valid website URL is required.")
        return result

    target_url = target_url.strip()

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    try:
        validate_public_url(target_url)

        parsed = urlsplit(target_url)

        hostname = parsed.hostname

        https_url = urlunsplit((
            "https",
            hostname,
            parsed.path or "/",
            parsed.query,
            "",
        ))

        http_url = urlunsplit((
            "http",
            hostname,
            parsed.path or "/",
            parsed.query,
            "",
        ))

    except ValueError as exc:
        result["errors"].append(str(exc))
        return result

    session = requests.Session()

    session.headers.update({
        "User-Agent": USER_AGENT
    })

    try:

        # Check HTTPS and certificate verification.
        try:
            response = safe_get(session, https_url)

            result["https_supported"] = True
            result["certificate_valid"] = True
            result["final_url"] = response.url

            result["checks"]["https"] = "passed"
            result["checks"]["certificate"] = "passed"

            response.close()

        except requests.exceptions.SSLError:
            result["https_supported"] = False
            result["certificate_valid"] = False

            result["checks"]["https"] = "failed"
            result["checks"]["certificate"] = "failed"

            result["errors"].append(
                "HTTPS connection failed certificate verification."
            )

        except requests.exceptions.TooManyRedirects:
            result["checks"]["https"] = "inconclusive"
            result["errors"].append(
                "HTTPS redirect limit was exceeded."
            )

        except (requests.RequestException, ValueError) as exc:
            result["checks"]["https"] = "inconclusive"

            result["errors"].append(
                f"HTTPS check could not be completed: {type(exc).__name__}"
            )

        # Check HTTP-to-HTTPS redirect behavior.
        try:
            response = safe_get(session, http_url)

            result["http_redirects_to_https"] = (
                urlsplit(response.url).scheme == "https"
            )

            result["checks"]["http_redirect"] = (
                "passed"
                if result["http_redirects_to_https"]
                else "failed"
            )

            response.close()

        except (requests.RequestException, ValueError) as exc:
            result["checks"]["http_redirect"] = "inconclusive"

            result["errors"].append(
                f"HTTP redirect check could not be completed: "
                f"{type(exc).__name__}"
            )

        # Only create findings for confirmed observations.

        if result["certificate_valid"] is False:
            result["findings"].append({
                "title": "TLS certificate verification failed",
                "severity": "High",
                "category": "HTTPS Configuration",
                "description": (
                    "The HTTPS connection failed normal certificate "
                    "verification."
                ),
                "recommendation": (
                    "Check certificate validity, hostname coverage, "
                    "expiration, and certificate chain configuration."
                ),
                "evidence": (
                    "The HTTPS request raised a certificate verification error."
                ),
            })

        if result["http_redirects_to_https"] is False:
            result["findings"].append({
                "title": "HTTP does not redirect to HTTPS",
                "severity": "Medium",
                "category": "HTTPS Configuration",
                "description": (
                    "The HTTP request completed, but its final URL "
                    "still uses HTTP."
                ),
                "recommendation": (
                    "Configure HTTP requests to redirect to the "
                    "equivalent HTTPS URL where appropriate."
                ),
                "evidence": (
                    f"Final URL after HTTP request: {http_url}"
                ),
            })

    finally:
        session.close()

    return result