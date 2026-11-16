# valida-sign

Aplicação web interna que valida lotes de PDFs: assinatura digital (válida/inválida,
**qualificada** ou **avançada**) e conformidade **PDF/A**, com relatório em CSV/XLSX.
Os PDFs são processados em pasta temporária e apagados ao fim da requisição; a rede
externa só é usada para consultar LCR/OCSP (sem enviar o documento).

## Subir

```bash
# 1. Baixe as raízes ICP-Brasil (URL publicada pelo ITI em https://acraiz.icpbrasil.gov.br)
python scripts/update_icp_roots.py --url <URL-https-do-pacote> --sha256 <impressão-digital-da-raiz>
# (sem --sha256, o script só imprime as impressões digitais; confira com o ITI e rode de novo com --yes)

# 2. Suba
# informe o SHA-256 do instalador do veraPDF (conferido no site oficial)
VERAPDF_SHA256=<hash> docker compose up -d --build
curl localhost:18642/healthz    # ok (porta do host; troque com VALIDA_HOST_PORT)
```

Abra `http://<servidor>:18642`. Sem raízes em `app/trust/icp_brasil/`, toda assinatura sai
como "avançada" (nenhuma cadeia chega a uma raiz ICP-Brasil).

## Configuração (variáveis `VALIDA_*`)

| Variável | Padrão | O que faz |
|---|---|---|
| `VALIDA_AUTH_ENABLED` | `false` | Liga o login por token (`Authorization: Bearer <token>`) |
| `VALIDA_AUTH_TOKENS` | `[]` | Lista JSON de tokens aceitos |
| `VALIDA_MAX_FILES_PER_BATCH` | `50` | Máx. de arquivos por lote |
| `VALIDA_MAX_FILE_SIZE_MB` | `100` | Máx. por arquivo |
| `VALIDA_MAX_BATCH_SIZE_MB` | `500` | Máx. do lote inteiro (checado pelo Content-Length antes de ler o corpo) |
| `VALIDA_MAX_CONCURRENCY` | `4` | Arquivos validados em paralelo |
| `VALIDA_FETCH_TIMEOUT_S` | `10` | Timeout de consulta LCR/OCSP |
| `VALIDA_REVOCATION_MODE` | `soft-fail` | `require`: revogação não confirmada = inválida |
| `VALIDA_VERAPDF_BIN` | `verapdf` | Caminho do veraPDF |
| `VALIDA_ICP_ROOTS_DIR` | `app/trust/icp_brasil` | Raízes ICP-Brasil (cadeia que chega aqui = qualificada) |
| `VALIDA_OTHER_ROOTS_DIR` | `app/trust/other` | Raízes confiáveis fora da ICP (ex.: gov.br): cadeia verificada, assinatura continua avançada. Certificados não autoassinados nesta pasta servem só para completar a cadeia |

Exemplo para ligar o login: `VALIDA_AUTH_ENABLED=true VALIDA_AUTH_TOKENS='["meu-token"]'`.

**Segurança:** o login vem desligado (uso em rede interna) e a aplicação registra um aviso ao iniciar. Se a porta for acessível a quem não deve usar, ligue `VALIDA_AUTH_ENABLED`. Respostas de LCR/OCSP ficam em cache por 10 minutos.

## Como ler o resultado

- **Qualificada:** a cadeia do certificado chega a uma raiz ICP-Brasil.
- **Avançada:** documento íntegro e cadeia que chega a uma raiz confiável fora da ICP-Brasil (ex.: gov.br, cadeia incluída em `app/trust/other`). Se a cadeia não chega a nenhuma raiz conhecida, vem com o aviso "Cadeia fora da ICP-Brasil".
- **SHA-1:** assinatura com resumo SHA-1 é **inválida** (o validador do ITI reprova).
- **Válida (arquivo alterado após a assinatura):** a assinatura está íntegra, mas o arquivo foi alterado depois dela de um jeito que a análise automática não classifica como inofensivo (comum quando outra ferramenta assina em seguida). Confira no validar.iti.gov.br.
- **Válida (revogação não verificada):** LCR/OCSP inacessível ou bloqueada.
- **Sem carimbo do tempo:** validada na data atual; certificado vencido sem carimbo confiável é **inválida** (não dá para provar que era válido ao assinar).
- **Com carimbo do tempo confiável:** a cadeia é validada na data do carimbo (documentos antigos continuam válidos).
- Carimbo de TSA fora das raízes é ignorado, com aviso.

## Desenvolvimento

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

Testes de PDF/A com o binário real são ignorados se o veraPDF não estiver instalado.

## Publicar atrás do Traefik + Cloudflare (LXC Debian no Proxmox)

- **LXC:** o Docker dentro de LXC exige `nesting=1` (e, em LXC sem privilégios, `keyctl=1`) em *Options → Features*.
- **Porta:** o contêiner escuta em 8000 e o host publica `18642` (`VALIDA_HOST_PORT` no `.env` para mudar).
- **Traefik** (provider de arquivo; troque o IP pelo da LXC):

```yaml
http:
  routers:
    valida-sign:
      rule: Host(`valida.seudominio.com.br`)
      entryPoints: [websecure]
      tls: {}
      service: valida-sign
  services:
    valida-sign:
      loadBalancer:
        servers:
          - url: http://IP-DA-LXC:18642
```

- **Login:** a aplicação processa documentos de cartório; exposta na internet, ligue o login no `.env`:
  `VALIDA_AUTH_ENABLED=true` e `VALIDA_AUTH_TOKENS=["token-longo-e-aleatorio"]`. De preferência proteja também com Cloudflare Access.
- **Limites do Cloudflare:** corpo máx. de 100 MB (plano gratuito; por isso o padrão é 90 MB por lote) e 100 s de espera por resposta (erro 524). Lotes com muitas assinaturas e LCR lenta podem passar disso; nesse caso envie menos arquivos por vez.
- **Firewall:** libere a porta 18642 só para o IP do Traefik.

## Implantar / atualizar na LXC

```
cp .env.example .env && chmod 600 .env   # preencha (só na primeira vez)
./deploy.sh              # lista os tags
./deploy.sh v0.1.0       # implanta o tag (rodar de novo com outro tag atualiza ou reverte)
```
