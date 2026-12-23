"""Regressões da revisão de código de 2026-12-23."""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app.models import SignatureStatus
from app.safe_fetch import UnsafeUrl, check_url
from app.signatures import validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import Cert, base_pdf, sign

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("url", [
    "http://169.254.169.254\\@93.184.216.34/x",
    "http://127.0.0.1:8000\\@93.184.216.34/x",
    "http://user:senha@93.184.216.34/x",
])
def test_url_with_backslash_or_userinfo_is_blocked(url):
    with pytest.raises(UnsafeUrl):
        check_url(url)


@pytest.mark.parametrize("url", ["http://a..b/x.crl", "http://[abc/x", "http://93.184.216.34:99999/x"])
def test_malformed_url_is_unsafe_url_not_crash(url):
    with pytest.raises(UnsafeUrl):
        check_url(url)


def test_cert_not_allowed_to_sign_is_invalida(write, ca, roots_dir, crl_server):
    leaf = Cert("SoCifra", issuer=ca, crl_url=CRL_URL, digital_signature=False,
                non_repudiation=False, key_encipherment=True)
    [r] = validate_signatures(write("ku.pdf", sign(base_pdf(), leaf)), roots_dir)
    assert r.status == SignatureStatus.INVALIDA


def _git_bash():
    git = shutil.which("git")
    if os.name != "nt":
        return shutil.which("bash")
    if not git:
        return None
    for parent in Path(git).parents:
        if (parent / "bin" / "bash.exe").exists():
            return str(parent / "bin" / "bash.exe")
    return None


def test_deploy_does_not_override_env_file_values(tmp_path):
    """O docker compose precisa ler o .env sozinho: uma variável do shell teria precedência."""
    bash = _git_bash()
    if not bash:
        pytest.skip("sem bash")
    shutil.copy(ROOT / "deploy.sh", tmp_path / "deploy.sh")
    (tmp_path / ".env").write_bytes(
        b'VERAPDF_SHA256=abc\nVALIDA_AUTH_ENABLED=true\n'
        b'VALIDA_AUTH_TOKENS=["segredo123"]\nVALIDA_HOST_PORT=19999\n')
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    bodies = {
        "git": "exit 0",
        "curl": 'echo "$@" > curl.log',
        "docker": 'echo "${VALIDA_AUTH_TOKENS-<unset>}" > docker.log',
    }
    for name, body in bodies.items():
        (stubs / name).write_bytes(f"#!/usr/bin/env bash\n{body}\n".encode())
        (stubs / name).chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VALIDA_", "VERAPDF_"))}
    p = subprocess.run([bash, "-c", 'PATH="$PWD/stubs:$PATH" bash deploy.sh v1'], cwd=tmp_path,
                       env=env, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    assert (tmp_path / "docker.log").read_text().strip() == "<unset>"
    assert "19999/healthz" in (tmp_path / "curl.log").read_text()


JS_HARNESS = r"""
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
const els = {};
const el = () => ({ hidden: false, disabled: false, textContent: '', value: '', children: [],
  classList: { add() {}, remove() {} }, addEventListener() {}, append() {},
  replaceChildren(...n) { this.children = n; }, insertRow() { return el(); },
  insertCell() { return el(); }, tBodies: null });
global.document = { getElementById: (id) => els[id] || (els[id] = el()),
  createElement: el, createTextNode: (t) => t };
global.localStorage = { getItem: () => null, setItem() {} };
global.FormData = class { append() {} };
const $ = global.document.getElementById;
$('tbl').tBodies = [el()]; $('tbl').hidden = true; $('csv').disabled = $('xlsx').disabled = true;
const ok = { ok: true, status: 200, json: async () => ({ reports: [], notices: ['aviso'] }) };
eval(script);
const state = () => ({ csv: $('csv').disabled, xlsx: $('xlsx').disabled,
  table: $('tbl').hidden, notices: $('notices').children.length });
(async () => {
  const out = {};
  global.fetch = async () => ok;
  setFiles([{ name: 'a.pdf' }]); await $('go').onclick();
  setFiles([{ name: 'b.pdf' }]); out.afterSelect = state();
  await $('go').onclick();
  global.fetch = async () => ({ ok: false, status: 413, json: async () => ({}) });
  await $('go').onclick(); out.afterError = state();
  let release; global.fetch = () => new Promise((r) => { release = r; });
  const pending = $('go').onclick();
  setFiles([{ name: 'c.pdf' }]); release(ok); await pending; out.stale = state();
  console.log(JSON.stringify(out));
})();
"""


def test_old_results_are_not_downloadable_for_a_new_batch(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("sem node")
    harness = tmp_path / "harness.js"
    harness.write_text(JS_HARNESS, encoding="utf-8")
    p = subprocess.run([node, str(harness), str(ROOT / "app" / "static" / "index.html")],
                       capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert p.returncode == 0, p.stderr
    clean = {"csv": True, "xlsx": True, "table": True, "notices": 0}
    assert json.loads(p.stdout) == {"afterSelect": clean, "afterError": clean, "stale": clean}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(os.name != "nt", reason="script PowerShell")
@pytest.mark.parametrize("args,stopped", [
    (["-m", "http.server", "{port}", "--bind", "127.0.0.1"], False),
    (["-m", "uvicorn", "app.main:app", "--port", "{port}"], True),
])
def test_baixar_only_stops_valida_sign(args, stopped):
    port = _free_port()
    server = subprocess.Popen([sys.executable] + [a.format(port=port) for a in args], cwd=ROOT,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def listening():
        with socket.socket() as s:
            return s.connect_ex(("127.0.0.1", port)) == 0

    try:
        for _ in range(100):
            if listening():
                break
            time.sleep(0.1)
        assert listening()
        subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        str(ROOT / "baixar.ps1"), "-Porta", str(port)],
                       capture_output=True, timeout=60)
        time.sleep(1)
        assert listening() is not stopped
    finally:
        # encerra somente o processo criado por este teste (e o filho que o venv cria)
        subprocess.run(["taskkill", "/PID", str(server.pid), "/T", "/F"], capture_output=True)


def test_self_signed_cert_not_allowed_to_sign_is_invalida(write, roots_dir):
    leaf = Cert("Autoassinado", digital_signature=False, non_repudiation=False,
                key_encipherment=True)
    leaf_pdf = write("ku_self.pdf", sign(base_pdf(), leaf))
    [r] = validate_signatures(leaf_pdf, roots_dir)
    assert r.status == SignatureStatus.INVALIDA
