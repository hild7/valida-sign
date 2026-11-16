"""Busca de LCR/OCSP/AIA com proteção anti-SSRF.

Só http/https, só endereços públicos (is_global), sem seguir redirecionamentos
automaticamente (cada salto é revalidado) e com timeout.
Limitação conhecida: a resolução DNS é checada antes da conexão (janela de
DNS rebinding não coberta).
"""
import ipaddress
import socket
from asyncio import to_thread
from urllib.parse import urljoin, urlparse

import requests
from pyhanko_certvalidator.fetchers.api import FetcherBackend, Fetchers, FetchLimits
from pyhanko_certvalidator.fetchers.common_utils import FetchBudget
from pyhanko_certvalidator.fetchers.requests_fetchers.cert_fetch_client import (
    RequestsCertificateFetcher,
)
from pyhanko_certvalidator.fetchers.requests_fetchers.crl_client import RequestsCRLFetcher
from pyhanko_certvalidator.fetchers.requests_fetchers.ocsp_client import RequestsOCSPFetcher

MAX_REDIRECTS = 3


class UnsafeUrl(requests.RequestException):
    pass


def check_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise UnsafeUrl(f"URL não permitida: {url}")
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except OSError as e:
        raise UnsafeUrl(f"host não resolvido: {parsed.hostname}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise UnsafeUrl(f"endereço não público bloqueado: {ip}")


class _GuardedMixin:
    def _get(self, url, *, acceptable_content_types):
        def task():
            headers = {
                "Accept": ",".join(acceptable_content_types),
                "User-Agent": self.user_agent,
            }
            current = url
            for _ in range(MAX_REDIRECTS + 1):
                check_url(current)
                response = requests.get(
                    url=current, timeout=self.per_request_timeout,
                    headers=headers, allow_redirects=False)
                if response.is_redirect and "Location" in response.headers:
                    current = urljoin(current, response.headers["Location"])
                    continue
                if response.status_code != 200:
                    raise requests.RequestException(f"status code {response.status_code}")
                return response
            raise requests.RequestException("redirecionamentos demais")

        return to_thread(task)

    def _post(self, url, data, *, content_type, acceptable_content_types):
        def task():
            check_url(url)
            headers = {
                "Accept": ",".join(acceptable_content_types),
                "User-Agent": self.user_agent,
                "Content-Type": content_type,
            }
            response = requests.post(
                url=url, timeout=self.per_request_timeout, headers=headers,
                data=data, allow_redirects=False)
            if response.status_code != 200:
                raise requests.RequestException(f"status code {response.status_code}")
            return response

        return to_thread(task)


class _GuardedCert(_GuardedMixin, RequestsCertificateFetcher):
    pass


class _GuardedCRL(_GuardedMixin, RequestsCRLFetcher):
    pass


class _GuardedOCSP(_GuardedMixin, RequestsOCSPFetcher):
    pass


class GuardedFetcherBackend(FetcherBackend):
    def __init__(self, per_request_timeout: int = 10):
        self.per_request_timeout = per_request_timeout
        self.limits = FetchLimits()

    def get_fetchers(self) -> Fetchers:
        to = self.per_request_timeout
        budget = FetchBudget(self.limits)
        return Fetchers(
            ocsp_fetcher=_GuardedOCSP(per_request_timeout=to, budget=budget),
            crl_fetcher=_GuardedCRL(per_request_timeout=to, budget=budget),
            cert_fetcher=_GuardedCert(per_request_timeout=to, budget=budget),
        )

    async def close(self):
        return
