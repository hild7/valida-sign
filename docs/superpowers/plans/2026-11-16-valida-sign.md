# valida-sign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Web app interna (Docker) que valida lotes de PDFs: assinatura digital (válida/inválida, qualificada/avançada) e conformidade PDF/A, com relatório baixável em CSV/XLSX.

**Architecture:** FastAPI stateless. `POST /api/validate` recebe PDFs, processa em pasta temporária apagada ao fim, devolve JSON. `POST /api/report/{csv|xlsx}` recebe esse JSON e devolve a planilha (nada fica guardado no servidor). Auth e limites ficam em módulos isolados e configuráveis por variáveis de ambiente, para virar SaaS depois.

**Tech Stack:** Python 3.12, FastAPI, pyHanko (+pyhanko-certvalidator), veraPDF (CLI, Java), openpyxl, pytest, httpx, Docker.

**Spec:** `docs/superpowers/specs/2026-11-16-valida-sign-design.md`

## Global Constraints

- PDFs nunca saem da rede interna; únicas conexões externas: LCR/OCSP (sem enviar o documento).
- Arquivos tratados em pasta temporária/memória e apagados ao fim da requisição.
- Qualificada = cadeia chega a raiz ICP-Brasil (Lei 14.063/2020); caso contrário, avançada.
- Revogação não verificável => status `VALIDA_REVOGACAO_NAO_VERIFICADA`, nunca `VALIDA` silencioso.
- Assinatura íntegra com cadeia não ICP-Brasil => `VALIDA`, tipo `AVANCADA`, com `warning` "Cadeia fora da ICP-Brasil: identidade não verificada pela ICP" (decisão do usuário).
- Validar no momento da assinatura quando houver carimbo do tempo; sem carimbo, validar na data atual e preencher `warning` "Sem carimbo do tempo: validada na data atual".
- Buscas de LCR/OCSP/AIA: só http/https, bloquear IPs privados/loopback/link-local (anti-SSRF), timeout configurável (padrão 10 s).
- Nome de arquivo do usuário nunca é usado como caminho: gravar com nome gerado pelo servidor; o original só aparece no relatório.
- Contêiner roda sem root.
- Relatório: uma linha por assinatura; arquivo sem assinatura = uma linha "sem assinatura".
- PDF/A: aceitar partes 1–4; relatório mostra a parte/nível.
- Login desligado por padrão; limite padrão 50 arquivos/lote e 100 MB/arquivo; ambos configuráveis.
- Fora do escopo: metadados, .p7s/XML, assinar/corrigir PDFs.
- Raízes ICP-Brasil embutidas em `app/trust/icp_brasil/*.crt` com script de atualização.

## Review Focus

- PDF criptografado, corrompido ou não-PDF com extensão .pdf: linha com erro claro, lote continua.
- Certificado vencido hoje mas válido na data da assinatura (documento antigo): validar no momento da assinatura, ou avisar se não houver carimbo.
- Documento modificado após a assinatura: `INVALIDA` com motivo.
- LCR/OCSP inacessível (sem internet): `VALIDA_REVOGACAO_NAO_VERIFICADA`.
- Nome de arquivo com `=`/`+`/`-`/`@` no início (injeção em planilha), `../` (travessia de caminho), duplicado ou com acentos.
- PDF malicioso cujo certificado aponta LCR/OCSP para IP interno (SSRF): busca bloqueada, resultado com aviso.

---

### Task 1: Scaffold e configuração

**Files:**
- Create: `pyproject.toml`, `app/__init__.py`, `app/config.py`, `tests/test_config.py`, `.gitignore`

**Interfaces:**
- Produces: `Settings` (pydantic-settings) com `auth_enabled: bool=False`, `auth_tokens: list[str]=[]`, `max_files_per_batch: int=50`, `max_file_size_mb: int=100`, `fetch_timeout_s: int=10`, `max_concurrency: int=4`, `revocation_mode: Literal["soft-fail","require"]="soft-fail"`; `get_settings() -> Settings` (cacheado); env prefix `VALIDA_`.

- [ ] **Step 1:** `git init`; criar `pyproject.toml` com as dependências acima, mais `pydantic-settings` e `python-multipart`, e `pytest` em dev.
- [ ] **Step 2: Test** `test_defaults` (auth_enabled False, max_files_per_batch 50, max_file_size_mb 100, fetch_timeout_s 10) e `test_env_override` (`VALIDA_MAX_FILES_PER_BATCH=3` => 3; `VALIDA_AUTH_TOKENS='["a","b"]'` => ["a","b"]).
- [ ] **Step 3:** Rodar `pytest tests/test_config.py -v`; esperado FAIL (módulo inexistente).
- [ ] **Step 4:** Implementar `app/config.py` conforme Interfaces.
- [ ] **Step 5:** Rodar de novo; esperado PASS.
- [ ] **Step 6:** `git add -A && git commit -m "feat: scaffold e configuração"`

### Task 2: Modelos e classificação qualificada/avançada

**Files:**
- Create: `app/models.py`, `app/classify.py`, `app/trust/icp_brasil/.gitkeep`, `tests/test_classify.py`

**Interfaces:**
- Produces (`app/models.py`, dataclasses): `SignatureStatus` (str enum: `VALIDA`, `INVALIDA`, `VALIDA_REVOGACAO_NAO_VERIFICADA`); `SignatureKind` (`QUALIFICADA`, `AVANCADA`); `SignatureResult(field_name:str, signer:str, status:SignatureStatus, kind:SignatureKind|None, reason:str|None, warning:str|None, signed_at:str|None)`; `PdfaResult(is_pdfa:bool, part:str|None, error:str|None)`; `FileReport(filename:str, signatures:list[SignatureResult], pdfa:PdfaResult|None, error:str|None)`.
- Produces (`app/classify.py`): `load_icp_roots(directory: Path) -> set[str]` (SHA-256 hex dos certificados .crt/.pem); `classify_kind(chain_root_fingerprint: str, icp_roots: set[str]) -> SignatureKind`.

- [ ] **Step 1: Test** `test_root_in_set_is_qualificada`, `test_root_not_in_set_is_avancada`, `test_load_icp_roots_reads_pem_and_der` (gerar 2 certs com `cryptography` em tmp_path), `test_load_icp_roots_empty_dir_returns_empty_set`.
- [ ] **Step 2:** Rodar; esperado FAIL.
- [ ] **Step 3:** Implementar modelos e `classify.py`.
- [ ] **Step 4:** Rodar; esperado PASS. Commit `feat: modelos e classificação`.

### Task 3: Validação de assinaturas (pyHanko)

**Files:**
- Create: `app/signatures.py`, `tests/conftest.py` (fixtures que geram PDFs), `tests/test_signatures.py`

**Interfaces:**
- Consumes: `SignatureResult`, `classify_kind`, `Settings.revocation_mode`.
- Produces: `validate_signatures(pdf_path: Path, icp_roots_dir: Path, revocation_mode: str, fetch_timeout_s: int) -> list[SignatureResult]` — lista vazia se não houver assinatura; levanta `PdfUnreadable(msg)` (definida em `app/signatures.py`) para criptografado/corrompido/não-PDF.

- [ ] **Step 1:** Em `conftest.py`, fixtures: `unsigned_pdf`, `signed_pdf` (assinado com cert autoassinado via `pyhanko.sign`, cadeia de confiança = esse cert, usado como "raiz" num dir de roots de teste), `signed_pdf_non_icp` (íntegro, cadeia fora do dir ICP), `signed_with_timestamp_expired_cert` (cert vencido hoje, carimbo dentro da validade), `signed_expired_cert_no_timestamp`, `tampered_pdf` (bytes alterados após assinar), `double_signed_pdf`, `encrypted_pdf`, `fake_pdf` (texto com extensão .pdf).
- [ ] **Step 2: Tests:** `test_unsigned_returns_empty`; `test_valid_signature_with_icp_root_is_qualificada`; `test_intact_non_icp_chain_is_valida_avancada_with_warning` (status VALIDA, kind AVANCADA, warning contém "fora da ICP-Brasil"); `test_expired_cert_with_timestamp_validated_at_signing_time` (VALIDA, sem aviso de data); `test_expired_cert_without_timestamp_has_warning`; `test_crl_url_to_private_ip_is_blocked` (nenhuma conexão feita; aviso presente); `test_tampered_is_invalida_with_reason`; `test_double_signed_returns_two_results`; `test_revocation_unreachable_gives_valida_revogacao_nao_verificada` (cert com URL de LCR inalcançável, modo soft-fail); `test_encrypted_raises_pdf_unreadable`; `test_fake_pdf_raises_pdf_unreadable`.
- [ ] **Step 3:** Rodar; esperado FAIL.
- [ ] **Step 4:** Implementar com `pyhanko.pdf_utils.reader.PdfFileReader`, `validate_pdf_signature` e `ValidationContext` (trust roots = certs do dir; `allow_fetching=True`; `revocation_mode` conforme parâmetro). Status `INVALIDA` quando `intact` ou `valid` forem falsos; reason em português curto. Cadeia não ICP-Brasil com documento íntegro => `VALIDA`/`AVANCADA` + `warning` (ver Global Constraints). Raiz da cadeia = `status.validation_path` do pyHanko, primeiro elemento. Revogação: validar em modo estrito e, se falhar apenas por não conseguir consultar LCR/OCSP, rebaixar para `VALIDA_REVOGACAO_NAO_VERIFICADA` (não depender de flag do modo soft-fail). Fetcher de LCR/OCSP/AIA customizado que aplica as regras anti-SSRF e o timeout.
- [ ] **Step 5:** Rodar; esperado PASS. Commit `feat: validação de assinaturas`.

### Task 4: Verificação PDF/A (veraPDF)

**Files:**
- Create: `app/pdfa.py`, `tests/test_pdfa.py`, `tests/fixtures/pdfa_sample.pdf`

**Interfaces:**
- Produces: `check_pdfa(pdf_path: Path, verapdf_bin: str = "verapdf") -> PdfaResult`. Usa `verapdf --format xml --flavour 0` (auto-detect) e lê `isCompliant` e o flavour (`1b`, `2u`, `3b`...) do XML.

- [ ] **Step 1: Tests:** `test_compliant_pdfa_reports_part` (usa fixture PDF/A real, espera `is_pdfa=True`, `part` começando com "PDF/A-"); `test_plain_pdf_is_not_pdfa`; `test_missing_verapdf_binary_gives_error` (bin inexistente => `PdfaResult(False, None, error contendo "veraPDF")`); testes de verapdf marcados `@pytest.mark.skipif(shutil.which("verapdf") is None)`.
- [ ] **Step 2:** Rodar; FAIL. Implementar com `subprocess.run(timeout=60)`; saída não-XML ou timeout => `error` preenchido.
- [ ] **Step 3:** Rodar; PASS. Commit `feat: verificação PDF/A`.

### Task 5: Relatório CSV/XLSX

**Files:**
- Create: `app/report.py`, `tests/test_report.py`

**Interfaces:**
- Consumes: `FileReport`.
- Produces: `report_rows(reports: list[FileReport]) -> list[dict]`; `to_csv(reports) -> bytes` (UTF-8 com BOM, separador `;`); `to_xlsx(reports) -> bytes`. Colunas: `Arquivo`, `Assinatura`, `Signatário`, `Situação`, `Tipo`, `Motivo`, `Aviso`, `Data da assinatura`, `PDF/A`, `Erro`.

- [ ] **Step 1: Tests:** `test_unsigned_file_has_single_row_sem_assinatura`; `test_two_signatures_two_rows_same_filename`; `test_error_file_row_has_erro_column`; `test_formula_injection_filename_is_neutralized` (`"=HYPERLINK(...)"` sai prefixado com `'`); `test_xlsx_roundtrip_with_openpyxl` (lê de volta e confere cabeçalho); `test_csv_has_bom_and_semicolon`.
- [ ] **Step 2:** Rodar; FAIL. Implementar. Rodar; PASS. Commit `feat: relatório`.

### Task 6: Camada de autenticação e limites

**Files:**
- Create: `app/auth.py`, `app/limits.py`, `tests/test_auth_limits.py`

**Interfaces:**
- Produces: `require_auth(request) -> None` (dependência FastAPI; se `auth_enabled` False não faz nada; se True exige `Authorization: Bearer <token>` em `auth_tokens`, comparando com `hmac.compare_digest`, senão `HTTPException(401)`); `enforce_limits(files: list[UploadFile], settings) -> None` (`HTTPException(413)` com mensagem em português se exceder `max_files_per_batch`; o tamanho por arquivo é checado ao ler, via `read_limited(file, max_bytes) -> bytes` que levanta 413).

- [ ] **Step 1: Tests** (app mínimo FastAPI com as dependências): login desligado deixa passar; ligado sem token => 401; token errado => 401; token certo => 200; lote com limite+1 arquivos => 413; arquivo maior que o limite => 413; limites vêm de `Settings` (muda por env).
- [ ] **Step 2:** FAIL; implementar; PASS. Commit `feat: auth e limites configuráveis`.

### Task 7: API e interface

**Files:**
- Create: `app/main.py`, `app/static/index.html`, `tests/test_api.py`

**Interfaces:**
- Consumes: tudo acima.
- Produces: `POST /api/validate` (multipart `files`) => `{"reports":[FileReport como dict]}`; `POST /api/report/{fmt}` (`fmt` em `csv|xlsx`, corpo = esse JSON, máx. 5 MB, também protegido por `require_auth`) => arquivo para download; `GET /` serve `index.html`; `GET /healthz`. `validate_batch(files, settings) -> list[FileReport]` em `main.py`, usando `TemporaryDirectory` por requisição; erro em um arquivo (PdfUnreadable, não-.pdf, falha do veraPDF) vira `FileReport.error` sem derrubar o lote; nomes duplicados preservados; cada PDF é gravado como `<uuid>.pdf`; endpoints síncronos (`def`) com no máximo `max_concurrency` arquivos em paralelo (ThreadPoolExecutor), pois veraPDF e rede bloqueiam.

- [ ] **Step 1: Tests (TestClient):** `test_validate_signed_pdf_returns_report`; `test_one_bad_file_does_not_break_batch`; `test_non_pdf_extension_reports_error`; `test_duplicate_filenames_both_reported`; `test_path_traversal_filename_is_safe` (`../../x.pdf` não escreve fora da pasta temporária e aparece intacto no relatório); `test_report_endpoint_requires_auth_and_size_limit`; `test_temp_files_removed_after_request` (monkeypatch de `tempfile.TemporaryDirectory` registrando o caminho e conferindo que não existe depois); `test_report_csv_and_xlsx_download` (content-type e `Content-Disposition`); `test_limit_exceeded_returns_413`; `test_auth_enabled_requires_token`.
- [ ] **Step 2:** FAIL. Implementar `main.py` e `index.html` (uma página: arrastar PDFs, tabela de resultados com badges Qualificada/Avançada/Inválida/Sem assinatura, PDF/A, avisos de revogação, botões "Baixar CSV/XLSX"; campo de token só aparece se a API responder 401).
- [ ] **Step 3:** PASS. Commit `feat: API e interface`.

### Task 8: Docker e raízes ICP-Brasil

**Files:**
- Create: `Dockerfile`, `docker-compose.yml`, `scripts/update_icp_roots.py`, `README.md`

**Interfaces:**
- Produces: imagem com Python 3.12, JRE e veraPDF (instalador/zip oficial, versão fixada no Dockerfile) instalados, executando como usuário não-root; `docker compose up` expõe porta 8000; `python scripts/update_icp_roots.py` baixa as raízes ICP-Brasil publicadas pelo ITI (URL como argumento `--url`, sem valor fixo no código além de default documentado no README) para `app/trust/icp_brasil/`, verifica que são certificados X.509 CA e imprime as impressões digitais.

- [ ] **Step 1:** Escrever o Dockerfile e o compose (variáveis `VALIDA_*` documentadas no README, incluindo como ligar login e mudar limites).
- [ ] **Step 2:** `docker compose build && docker compose up -d`; `curl localhost:8000/healthz` => `ok`.
- [ ] **Step 3:** Rodar `scripts/update_icp_roots.py`; confirmar que o dir de raízes tem certificados; validar manualmente um PDF real de cartório assinado com ICP-Brasil e comparar o resultado com validar.iti.gov.br.
- [ ] **Step 4:** Commit `feat: docker e raízes ICP-Brasil`.

---

## Auto-revisão

- **Cobertura da spec:** assinatura+tipo (T2,T3), PDF/A (T4), relatório por assinatura (T5), servidor interno/Docker (T8), arquivos efêmeros (T7), login e limites configuráveis (T1,T6), aviso de revogação (T3), raízes atualizáveis (T8). Metadados fora do escopo, conforme decidido.
- **Revisão de código (2026-11-16):** corrigidos avançada não-ICP com aviso, validação no momento da assinatura, detecção de revogação, SSRF, nome de arquivo, limite 100 MB, concorrência, comparação segura de token, endpoint de relatório protegido, dependências e contêiner sem root.
- **Consistência de tipos:** `SignatureResult`, `PdfaResult`, `FileReport` definidos na T2 e usados igual em T3–T7; `PdfUnreadable` definida na T3 e tratada na T7.
- **Review Focus:** criptografado/corrompido/não-PDF (T3, T7), alteração após assinar (T3), revogação inacessível (T3), injeção em planilha e nomes duplicados (T5, T7).
