import pytest

from scanner.engine import safe_fetch, validate_target_url, scan_website


def test_rejects_localhost():
    with pytest.raises(ValueError):
        validate_target_url("http://localhost")


def test_rejects_loopback_ip():
    with pytest.raises(ValueError):
        validate_target_url("http://127.0.0.1")


def test_rejects_unsupported_scheme():
    with pytest.raises(ValueError):
        validate_target_url("ftp://example.com")


def test_rejects_non_standard_port():
    with pytest.raises(ValueError):
        validate_target_url("https://example.com:8080")


def test_rejects_empty_url():
    with pytest.raises(ValueError):
        validate_target_url("")


def test_scan_result_contains_expected_fields():
    # This test checks the scanner's result structure without making
    # a network request.
    from scanner.scoring import calculate_security_score

    result = calculate_security_score([])

    assert result["score"] == 100
    assert result["rating"] == "Excellent"
    assert result["total_findings"] == 0

    from scanner.engine import safe_fetch


class FakeResponse:
    def __init__(self, status_code, headers=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.closed = False

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, responses):
        self.responses = responses
        self.request_count = 0

    def get(self, url, **kwargs):
        self.request_count += 1
        return self.responses.pop(0)


def test_rejects_localhost_redirect(monkeypatch):
    def fake_validate(url):
        if "localhost" in url:
            raise ValueError("Local destinations are not allowed.")
        return url

    monkeypatch.setattr(
        "scanner.engine.validate_target_url",
        fake_validate
    )

    session = FakeSession([
        FakeResponse(302, {"Location": "http://localhost"})
    ])

    with pytest.raises(ValueError):
        safe_fetch(session, "https://example.com")

    assert session.request_count == 1


def test_rejects_private_ip_redirect(monkeypatch):
    def fake_validate(url):
        if "192.168.1.1" in url:
            raise ValueError("Private destinations are not allowed.")
        return url

    monkeypatch.setattr(
        "scanner.engine.validate_target_url",
        fake_validate
    )

    session = FakeSession([
        FakeResponse(302, {"Location": "http://192.168.1.1"})
    ])

    with pytest.raises(ValueError):
        safe_fetch(session, "https://example.com")

    assert session.request_count == 1


def test_allows_valid_public_redirect(monkeypatch):
    monkeypatch.setattr(
        "scanner.engine.validate_target_url",
        lambda url: url
    )

    final_response = FakeResponse(200)

    session = FakeSession([
        FakeResponse(301, {"Location": "https://example.org"}),
        final_response
    ])

    response = safe_fetch(session, "https://example.com")

    assert response is final_response
    assert session.request_count == 2


def test_redirect_loop_is_limited(monkeypatch):
    monkeypatch.setattr(
        "scanner.engine.validate_target_url",
        lambda url: url
    )

    session = FakeSession([
        FakeResponse(302, {"Location": "https://example.com"})
        for _ in range(6)
    ])

    import requests

    with pytest.raises(requests.exceptions.TooManyRedirects):
        safe_fetch(session, "https://example.com")

    assert session.request_count == 6