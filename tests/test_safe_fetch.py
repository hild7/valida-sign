import pytest
import requests

from app.safe_fetch import UnsafeUrl, check_url


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/crl", "http://10.0.0.5/crl", "http://192.168.1.1/x",
    "http://169.254.169.254/latest", "http://[::1]/x", "ftp://93.184.216.34/x",
    "file:///etc/passwd", "http://localhost/x", "http://0.0.0.0/x",
])
def test_blocked_urls(url):
    with pytest.raises(UnsafeUrl):
        check_url(url)


def test_public_ip_allowed():
    check_url("http://93.184.216.34/crl.crl")  # não levanta


def test_unsafe_url_is_a_requests_exception():
    assert issubclass(UnsafeUrl, requests.RequestException)
