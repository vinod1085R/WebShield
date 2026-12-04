"""
WebShield unified scanning engine.

Combines security-header, HTTPS, and cookie checks into one
structured result. Only public HTTP/HTTPS websites are permitted.
"""

import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import requests

from scanner.headers import analyze_security_headers
from scanner.https_checker import check_https
from scanner.cookie_checker import analyze_cookies
from scanner.scoring import calculate_security_score


TIMEOUT_SECONDS = 8
MAX_REDIRECTS = 5
USER_AGENT = "WebShield-Security-Checker/1.0"

REDIRECT_CODES = {301, 302, 303, 307, 308}


def validate_target_url(target_url):
    """
    Validate a target URL and reject private or reserved destinations.
    """

    if not isinstance(target_url, str) or not target_url.strip():
        raise ValueError("Please enter a website URL.")

    target_url = target_url.strip()

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    try:
        parsed = urlsplit(target_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The website URL is invalid.") from exc

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not hostname:
        raise ValueError("Please enter a valid website hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing usernames or passwords are not allowed.")

    if port is not None and port not in (80, 443):
        raise ValueError("Only standard HTTP and HTTPS ports are allowed.")

    if parsed.scheme == "http" and port not in (None, 80):
        raise ValueError("HTTP targets must use port 80.")

    if parsed.scheme == "https" and port not in (None, 443):
        raise ValueError("HTTPS targets must use port 443.")

    if hostname.lower() == "localhost" or "." not in hostname:
        raise ValueError("Local or non-public hostnames are not allowed.")

    try:
        addresses = socket.getaddrinfo(
            hostname,
            port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ValueError("The hostname could not be resolved.") from exc

    if not addresses:
        raise ValueError("The hostname did not resolve to an IP address.")

    for address in addresses:
        ip_text = address[4][0].split("%")[0]

        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError as exc:
            raise ValueError("The hostname resolved to an invalid IP address.") from exc

        if not ip.is_global:
            raise ValueError(
                "Private, local, and reserved network destinations are not allowed."
            )

    return target_url


def safe_fetch(session, target_url):
    """
    Fetch a website while validating every redirect before following it.

    Automatic redirects are disabled.
    """

    current_url = validate_target_url(target_url)

    for redirect_number in range(MAX_REDIRECTS + 1):

        response = session.get(
            current_url,
            timeout=TIMEOUT_SECONDS,
            allow_redirects=False,
            stream=True,
        )

        if response.status_code not in REDIRECT_CODES:
            return response

        location = response.headers.get("Location")

        if not location:
            return response

        next_url = urljoin(current_url, location)

        response.close()

        if redirect_number >= MAX_REDIRECTS:
            raise requests.exceptions.TooManyRedirects(
                "Maximum redirect limit reached."
            )

        # Validate the new destination before making another request.
        current_url = validate_target_url(next_url)

    raise requests.exceptions.TooManyRedirects(
        "Maximum redirect limit reached."
    )


def scan_website(target_url):
    """
    Run the WebShield checks and return a combined scan result.

    The target must be a public website that the user is authorized to test.
    """

    target_url = validate_target_url(target_url)

    result = {
        "target_url": target_url,
        "status": "completed",
        "findings": [],
        "score": None,
        "rating": None,
        "total_findings": 0,
        "severity_breakdown": {},
        "https": {},
        "error": None,
    }

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    response = None

    try:
        # Fetch the website with redirect validation.
        response = safe_fetch(session, target_url)

        final_url = validate_target_url(response.url)
        result["final_url"] = final_url

        # Analyze security headers.
        result["findings"].extend(
            analyze_security_headers(response.headers)
        )

        # Analyze cookie security flags.
        result["findings"].extend(
            analyze_cookies(response)
        )

        # Check HTTPS and certificate configuration.
        response.close()
        response = None

        result["https"] = check_https(final_url)
        result["findings"].extend(result["https"]["findings"])

        # Calculate security score.
        scoring_result = calculate_security_score(result["findings"])

        result["score"] = scoring_result["score"]
        result["rating"] = scoring_result["rating"]
        result["total_findings"] = scoring_result["total_findings"]
        result["severity_breakdown"] = scoring_result["severity_breakdown"]

    except ValueError:
        raise

    except requests.exceptions.SSLError:
        result["status"] = "failed"
        result["error"] = (
            "The secure connection failed certificate verification."
        )

    except requests.exceptions.Timeout:
        result["status"] = "failed"
        result["error"] = (
            "The website took too long to respond. Try again later."
        )

    except requests.exceptions.TooManyRedirects:
        result["status"] = "failed"
        result["error"] = (
            "The website redirected too many times."
        )

    except requests.exceptions.RequestException as exc:
        result["status"] = "failed"
        result["error"] = (
            f"The website could not be scanned ({type(exc).__name__})."
        )

    finally:
        if response is not None:
            response.close()

        session.close()

    return result