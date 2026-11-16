"""Busca de LCR/OCSP/AIA com proteção anti-SSRF.

Só http/https, só endereços públicos (is_global; NAT64 e IPv4-mapeado também bloqueados), sem
seguir redirecionamentos automaticamente (cada salto é revalidado), sem proxy de ambiente, com
corpo limitado em bytes e prazo total, e com cache curto das respostas GET (LCR e certificados).
Limitação conhecida: a resolução DNS é checada antes da conexão (janela de DNS rebinding não
coberta).
"""
import ipaddress
import socket
import threading
import time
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
MAX_BODY_BYTES = 32 * 1024 * 1024  # LCRs da ICP-Brasil chegam a alguns MB
CACHE_TTL_S = 600
CACHE_MAX_ENTRIES = 128
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NO_PROXY = {"http": None, "https": None}

_cache: dict[str, tuple[float, requests.Response]] = {}
_cache_lock = threading.Lock()


class UnsafeUrl(requests.RequestException):
    pass


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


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
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            elif ip in _NAT64:
                raise UnsafeUrl(f"endereço NAT64 bloqueado: {ip}")
        if not ip.is_global:
            raise UnsafeUrl(f"endereço não público bloqueado: {ip}")


def read_body_limited(response, max_bytes: int = MAX_BODY_BYTES, deadline_s: float = 30,
                      chunk: int = 65536) -> bytes:
    """Lê o corpo em blocos, abortando se passar de max_bytes ou do prazo total."""
    start, data = time.monotonic(), bytearray()
    for part in response.iter_content(chunk_size=chunk):
        data.extend(part)
        if len(data) > max_bytes:
            raise requests.RequestException("resposta grande demais")
        if time.monotonic() - start > deadline_s:
            raise requests.RequestException("prazo total da busca excedido")
    return bytes(data)


def _finish(response, per_request_timeout):
    """Materializa o corpo (com limites) para que `.content` funcione como no requests."""
    response._content = read_body_limited(response, deadline_s=per_request_timeout * 3)
    response._content_consumed = True
    return response


class _GuardedMixin:
    def _get(self, url, *, acceptable_content_types):
        def task():
            now = time.monotonic()
            with _cache_lock:
                hit = _cache.get(url)
                if hit and now - hit[0] < CACHE_TTL_S:
                    return hit[1]
            headers = {
                "Accept": ",".join(acceptable_content_types),
                "User-Agent": self.user_agent,
            }
            current = url
            for _ in range(MAX_REDIRECTS + 1):
                check_url(current)
                response = requests.get(
                    url=current, timeout=self.per_request_timeout, headers=headers,
                    allow_redirects=False, stream=True, proxies=_NO_PROXY)
                if response.is_redirect and "Location" in response.headers:
                    current = urljoin(current, response.headers["Location"])
                    continue
                if response.status_code != 200:
                    raise requests.RequestException(f"status code {response.status_code}")
                response = _finish(response, self.per_request_timeout)
                with _cache_lock:
                    if len(_cache) >= CACHE_MAX_ENTRIES:
                        _cache.pop(next(iter(_cache)))
                    _cache[url] = (now, response)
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
                url=url, timeout=self.per_request_timeout, headers=headers, data=data,
                allow_redirects=False, stream=True, proxies=_NO_PROXY)
            if response.status_code != 200:
                raise requests.RequestException(f"status code {response.status_code}")
            return _finish(response, self.per_request_timeout)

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
