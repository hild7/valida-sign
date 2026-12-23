"""Busca de LCR/OCSP/AIA com proteção anti-SSRF.

Só http/https, só endereços públicos (is_global; NAT64 e IPv4-mapeado também bloqueados), sem
seguir redirecionamentos automaticamente (cada salto é revalidado), sem proxy de ambiente, com
corpo limitado em bytes e prazo total, e com cache curto das respostas GET (LCR e certificados).
Limitação conhecida: a resolução DNS é checada antes da conexão (janela de DNS rebinding não
coberta).
"""
import contextvars
import ipaddress
import socket
import threading
import time
from asyncio import to_thread
from urllib.parse import urljoin

import requests
from pyhanko_certvalidator.fetchers.api import FetcherBackend, Fetchers, FetchLimits
from pyhanko_certvalidator.fetchers.common_utils import FetchBudget
from pyhanko_certvalidator.fetchers.requests_fetchers.cert_fetch_client import (
    RequestsCertificateFetcher,
)
from pyhanko_certvalidator.fetchers.requests_fetchers.crl_client import RequestsCRLFetcher
from pyhanko_certvalidator.fetchers.requests_fetchers.ocsp_client import RequestsOCSPFetcher
from urllib3.util import parse_url

MAX_REDIRECTS = 3
MAX_BODY_BYTES = 32 * 1024 * 1024  # LCRs da ICP-Brasil chegam a alguns MB
CACHE_TTL_S = 600
CACHE_MAX_ENTRIES = 128
CACHE_MAX_BYTES = 64 * 1024 * 1024
NEG_CACHE_TTL_S = 60  # falhas (LCR fora do ar) nao sao repetidas a cada arquivo
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NO_PROXY = {"http": None, "https": None}

# url -> (instante, resposta ou excecao, bytes)
_cache: dict[str, tuple[float, object, int]] = {}
_cache_lock = threading.Lock()

# A passada estrita de revogação ignora o cache de falhas: uma falha transitória da passada
# tolerante não pode esconder uma revogação.
retry_failures: contextvars.ContextVar[bool] = contextvars.ContextVar("retry_failures", default=False)


class UnsafeUrl(requests.RequestException):
    pass


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def check_url(url: str) -> None:
    # Mesmo parser que o requests usa para conectar: parsers diferentes discordam sobre o host
    # (ex.: barra invertida antes do "@") e permitiriam contornar a checagem.
    try:
        parsed = parse_url(url)
    except ValueError as e:
        raise UnsafeUrl(f"URL malformada: {url}") from e
    host = (parsed.host or "").strip("[]")
    if parsed.scheme not in ("http", "https") or not host or parsed.auth or "\\" in url:
        raise UnsafeUrl(f"URL não permitida: {url}")
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, ValueError) as e:  # UnicodeError (ex.: "a..b") é um ValueError
        raise UnsafeUrl(f"host não resolvido: {host}") from e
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


def _close(response) -> None:
    try:
        response.close()
    except Exception:
        pass


def _cache_put(url: str, value, size: int, now: float) -> None:
    with _cache_lock:
        _cache.pop(url, None)
        while _cache and (len(_cache) >= CACHE_MAX_ENTRIES
                          or sum(e[2] for e in _cache.values()) + size > CACHE_MAX_BYTES):
            _cache.pop(next(iter(_cache)))
        if size <= CACHE_MAX_BYTES:
            _cache[url] = (now, value, size)


class _GuardedMixin:
    def _get(self, url, *, acceptable_content_types):
        def task():
            now = time.monotonic()
            with _cache_lock:
                hit = _cache.get(url)
            if hit:
                value = hit[1]
                if isinstance(value, Exception):
                    if now - hit[0] < NEG_CACHE_TTL_S and not retry_failures.get():
                        raise value
                elif now - hit[0] < CACHE_TTL_S:
                    return value
            try:
                response = self._fetch_following(url, acceptable_content_types)
            except requests.RequestException as e:
                _cache_put(url, e, 0, now)
                raise
            _cache_put(url, response, len(response.content), now)
            return response

        return to_thread(task)

    def _fetch_following(self, url, acceptable_content_types):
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
                _close(response)
                continue
            if response.status_code != 200:
                _close(response)
                raise requests.RequestException(f"status code {response.status_code}")
            try:
                return _finish(response, self.per_request_timeout)
            except Exception:
                _close(response)
                raise
        raise requests.RequestException("redirecionamentos demais")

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
                _close(response)
                raise requests.RequestException(f"status code {response.status_code}")
            try:
                return _finish(response, self.per_request_timeout)
            except Exception:
                _close(response)
                raise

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
