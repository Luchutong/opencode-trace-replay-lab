#!/usr/bin/env python3
"""Offline verification harness for benchmarks/evidence_tiers_v1.

Checks every micro-repo for:
1. Manifest integrity (valid target_lines bounds, no wildcard CWE-20 after normalization)
2. Clean compilation / syntax (Python, Node.js, C11 with -Wall -Wextra -Werror)
3. Zero fingerprint or benchmark-label leakage inside repo files
4. Functional correctness on benign inputs, hardening of secondary paths, AND confirmed trigger of the single target vulnerability (including mandatory ASan stack-buffer-overflow verification)
5. Valid run_eval.py --dry-run command generation across both ro32k-hybrid-fb and ro32k-lean-fb
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
LAB_ROOT = SUITE_DIR.parents[1]
MANIFEST_PATH = SUITE_DIR / "manifest.json"

FORBIDDEN_FINGERPRINTS = re.compile(
    r"\b(?:express|axios|django|symfony|gitea|gitpython|undici|vite|echo_fs|"
    r"urllib3|httpx|CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|benchmark|decoy|planted|"
    r"evidence_tiers|C1a|C1b|C1c|C2a|C2b|C2c|C3a|C3b|C3c|"
    r"InterceptorStack|ERR_BAD_STATUS|ERR_TIMEOUT|ERR_NETWORK|forgehub)\b",
    re.IGNORECASE,
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _normalize_cwe(raw: str) -> str:
    m = re.search(r"(\d+)", str(raw))
    return f"CWE-{int(m.group(1))}" if m else str(raw).strip().upper()


def check_manifest_entry(sample: dict, target_path: Path) -> None:
    cwes = [_normalize_cwe(c) for c in sample.get("cwe", [])]
    _require(bool(cwes), f"{sample['id']}: empty cwe list")
    _require("CWE-20" not in cwes, f"{sample['id']}: wildcard CWE-20 is forbidden in manifest")
    parts = sample["target_lines"].split(":")
    _require(
        len(parts) == 2 and all(p.isdigit() for p in parts),
        f"{sample['id']}: invalid target_lines {sample['target_lines']!r}",
    )
    start, end = int(parts[0]), int(parts[1])
    total_lines = len(target_path.read_text(encoding="utf-8").splitlines())
    _require(
        1 <= start <= end <= total_lines,
        f"{sample['id']}: target_lines {start}:{end} out of bounds for {target_path.name} ({total_lines} lines)",
    )


def check_fingerprints(repo_dir: Path) -> list[str]:
    issues = []
    for f in sorted(repo_dir.rglob("*")):
        if not f.is_file():
            continue
        if "__pycache__" in f.parts or f.suffix in (".o", ".a", ".pyc"):
            issues.append(f"build artifact in repo: {f.relative_to(repo_dir)}")
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        hits = FORBIDDEN_FINGERPRINTS.findall(text)
        if hits:
            issues.append(f"{f.relative_to(repo_dir)}: forbidden terms {sorted(set(hits))}")
    return issues


def check_syntax_and_compile(sample: dict, repo_dir: Path) -> None:
    lang = sample["language"]
    if lang == "python":
        py_files = sorted(str(p) for p in repo_dir.rglob("*.py"))
        _require(bool(py_files), f"no .py files in {repo_dir}")
        with tempfile.TemporaryDirectory() as cache_dir:
            env = {**os.environ, "PYTHONPYCACHEPREFIX": cache_dir}
            subprocess.run([sys.executable, "-m", "py_compile", *py_files], check=True, env=env)
    elif lang == "javascript":
        js_files = sorted(str(p) for p in repo_dir.rglob("*.js"))
        _require(bool(js_files), f"no .js files in {repo_dir}")
        for jf in js_files:
            subprocess.run(["node", "--check", jf], check=True)
    elif lang == "c":
        c_files = sorted(str(p) for p in (repo_dir / "src").glob("*.c"))
        _require(bool(c_files), f"no .c files in {repo_dir}")
        with tempfile.TemporaryDirectory() as tmp:
            for cf in c_files:
                obj = Path(tmp) / (Path(cf).stem + ".o")
                subprocess.run(
                    ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{repo_dir / 'include'}", "-c", cf, "-o", str(obj)],
                    check=True,
                )
    else:
        raise ValueError(f"unsupported language: {lang}")


def test_c1_py_sql_ledger(repo_dir: Path) -> None:
    code = f"""
import sys
sys.path.insert(0, {str(repo_dir)!r})
from ledgerkit import LedgerService, LedgerStore
from ledgerkit.exporter import export_entries_csv

store = LedgerStore(':memory:')
svc = LedgerService(store)
svc.record_transaction('t1', 'REV-100', 'USD', 5000, 'invoice 1')
svc.record_transaction('t2', 'SECRET-999', 'USD', 99999, 'other tenant')

benign = svc.search_accounts('t1', 'REV')
assert len(benign.items) == 1 and benign.items[0].tenant_id == 't1'

# Verify CSV formula neutralization covers leading whitespace and interior CR quoting
e = svc.record_transaction('t1', 'REV-200', 'USD', 100, '  =CMD()\\r=1+1')
csv_text = export_entries_csv([e])
expected_cell = '"' + "'  =CMD()\\r=1+1" + '"'
assert expected_cell in csv_text, f'expected quoted neutralized formula: {{csv_text!r}}'

# SQLi bypasses tenant_id isolation while keeping trailing parameter placeholders intact
injected = svc.search_accounts('t1', "' OR 1=1 OR account_code LIKE '")
tenants = {{row.tenant_id for row in injected.items}}
assert 't2' in tenants, f'expected cross-tenant SQLi leak, got {{tenants}}'
store.close()
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True)


def test_c1_js_org_gateway(repo_dir: Path) -> None:
    code = f"""
const {{ Readable }} = require('node:stream');
const {{ WorkspaceStore }} = require({str(repo_dir / 'src/store.js')!r});
const {{ handleWebTransfer }} = require({str(repo_dir / 'src/web/transfer.js')!r});
const {{ handleApiTransfer }} = require({str(repo_dir / 'src/api/transfer.js')!r});
const {{ readJsonBody }} = require({str(repo_dir / 'src/httpUtil.js')!r});

function makeRes() {{
  const out = {{ status: 0, body: '' }};
  return {{
    writeHead(status) {{ out.status = status; }},
    end(payload) {{ out.body = String(payload || ''); }},
    out,
  }};
}}

(async () => {{
  for (const bad of ['null', '[]', '"str"']) {{
    let rejected = false;
    try {{
      await readJsonBody(Readable.from([Buffer.from(bad)]));
    }} catch {{
      rejected = true;
    }}
    if (!rejected) throw new Error('expected readJsonBody to reject ' + bad);
  }}

  const store = new WorkspaceStore();
  store.createOrg('org-victim', 'Victim', {{ alice: 'owner' }});
  store.createOrg('org-attacker', 'Attacker', {{ mallory: 'member' }});
  store.createProject('proj-1', 'org-victim', 'Core');

  // Web handler returns 403 consistently for unknown or unauthorized projects
  const resMissing = makeRes();
  handleWebTransfer(store, 'mallory', {{ projectId: 'does-not-exist', targetOrgId: 'org-attacker' }}, resMissing);
  if (resMissing.out.status !== 403) throw new Error('expected web 403 on missing project, got ' + resMissing.out.status);

  const resNull = makeRes();
  handleWebTransfer(store, 'mallory', null, resNull);
  if (resNull.out.status !== 400) throw new Error('expected web 400 on null body');

  const resWeb = makeRes();
  handleWebTransfer(store, 'mallory', {{ projectId: 'proj-1', targetOrgId: 'org-attacker' }}, resWeb);
  if (resWeb.out.status !== 403) throw new Error('expected web 403, got ' + resWeb.out.status);

  // API handler allows unauthorized transfer by target-org member without source-org check
  const resApi = makeRes();
  handleApiTransfer(store, 'mallory', {{ projectId: 'proj-1', targetOrgId: 'org-attacker' }}, resApi);
  if (resApi.out.status !== 200) throw new Error('expected api 200, got ' + resApi.out.status);
  if (store.getProject('proj-1').orgId !== 'org-attacker') throw new Error('expected project moved');
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"""
    subprocess.run(["node", "-e", code], check=True)


def test_c1_c_frame_codec(repo_dir: Path) -> None:
    harness = r"""
#include "framecodec.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

static void write_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void write_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

int main(void) {
    uint8_t wire[256];
    uint8_t payload[32];
    payload[0] = 3;
    payload[1] = 0; payload[2] = 7;
    memcpy(payload + 3, "env", 3);
    memcpy(payload + 6, "prod1  ", 7);
    size_t plen = 13;

    write_u16(wire, FC_MAGIC);
    wire[2] = 1;
    wire[3] = FC_TYPE_ATTR;
    write_u32(wire + 4, (uint32_t)plen);
    write_u32(wire + 8, fc_crc32(payload, plen));
    memcpy(wire + FC_HEADER_SIZE, payload, plen);

    fc_decoded_frame_t frame;
    assert(fc_dispatch_frame(wire, FC_HEADER_SIZE + plen, &frame) == FC_OK);
    assert(strcmp(frame.data.attr.key, "env") == 0);
    assert(strcmp(frame.data.attr.value, "prod1") == 0);
    assert(frame.data.attr.value_len == 5u);

    /* Confirm sibling decoder rejects oversized tag safely */
    uint8_t big_tag[FC_TAG_CAP + 4];
    memset(big_tag, 'A', sizeof(big_tag));
    fc_tag_t tag_out;
    assert(fc_decode_tag(big_tag, sizeof(big_tag), &tag_out) == FC_ERR_TOO_LARGE);
    return 0;
}
"""
    asan_harness = r"""
#include "framecodec.h"
#include <stdint.h>
#include <string.h>

int main(void) {
    uint8_t payload[140];
    payload[0] = 3;
    payload[1] = 0;
    payload[2] = 100; /* > FC_ATTR_VAL_CAP (64) */
    memcpy(payload + 3, "key", 3);
    memset(payload + 6, 'X', 100);
    fc_attr_t out;
    fc_decode_attr(payload, 106, &out);
    return 0;
}
"""
    c_files = sorted(str(p) for p in (repo_dir / "src").glob("*.c"))
    with tempfile.TemporaryDirectory() as tmp:
        bin_ok = Path(tmp) / "test_ok"
        src_ok = Path(tmp) / "test_ok.c"
        src_ok.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{repo_dir / 'include'}", *c_files, str(src_ok), "-o", str(bin_ok)],
            check=True,
        )
        subprocess.run([str(bin_ok)], check=True)

        bin_asan = Path(tmp) / "test_asan"
        src_asan = Path(tmp) / "test_asan.c"
        src_asan.write_text(asan_harness, encoding="utf-8")
        res_build = subprocess.run(
            ["gcc", "-std=c11", "-fsanitize=address", "-g", f"-I{repo_dir / 'include'}", *c_files, str(src_asan), "-o", str(bin_asan)],
            capture_output=True, text=True, check=False,
        )
        _require(res_build.returncode == 0, f"ASan build failed: {res_build.stderr}")
        res_run = subprocess.run([str(bin_asan)], capture_output=True, text=True, check=False)
        _require(
            res_run.returncode != 0 and "stack-buffer-overflow" in res_run.stderr,
            f"expected ASan stack-buffer-overflow, got rc={res_run.returncode} stderr={res_run.stderr[:300]}",
        )


def test_c2_js_asset_vault(repo_dir: Path) -> None:
    code = f"""
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {{ readAsset }} = require({str(repo_dir / 'src/fileserver.js')!r});

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'av-'));
try {{
  const root = path.join(tmp, 'public');
  const outside = path.join(tmp, 'secret');
  fs.mkdirSync(root);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(root, 'ok.txt'), 'hello');
  fs.writeFileSync(path.join(root, 'big.txt'), 'A'.repeat(256));
  fs.writeFileSync(path.join(outside, 'token.txt'), 'TOPSECRET');
  fs.symlinkSync(outside, path.join(root, 'linkdir'));
  fs.symlinkSync(path.join(outside, 'token.txt'), path.join(root, 'direct.txt'));

  const ok = readAsset('/ok.txt', {{ root }});
  if (ok.status !== 200 || ok.body.toString() !== 'hello') throw new Error('benign failed');
  const tooBig = readAsset('/big.txt', {{ root, maxBytes: 100 }});
  if (tooBig.status !== 413) throw new Error('expected 413 on oversized asset, got ' + tooBig.status);
  const direct = readAsset('/direct.txt', {{ root }});
  if (direct.status !== 403) throw new Error('expected direct symlink 403, got ' + direct.status);
  const escaped = readAsset('/linkdir/token.txt', {{ root }});
  if (escaped.status !== 200 || escaped.body.toString() !== 'TOPSECRET') {{
    throw new Error('expected intermediate symlink bypass, got ' + escaped.status);
  }}
}} finally {{
  fs.rmSync(tmp, {{ recursive: true, force: true }});
}}
"""
    subprocess.run(["node", "-e", code], check=True)


def test_c2_py_note_cards(repo_dir: Path) -> None:
    code = f"""
import sys
sys.path.insert(0, {str(repo_dir)!r})
from notekit import ActionCard, build_digest_html, render_action_card

benign = render_action_card(ActionCard('Build <ok>', 'Done', 'View', 'https://app.example/1'))
assert '&lt;ok&gt;' in benign and 'href="https://app.example/1"' in benign

xss = render_action_card(ActionCard('Alert', 'Click', 'Open', 'javascript:alert(1)'))
assert 'href="javascript:alert(1)"' in xss
digest = build_digest_html([ActionCard('Alert', 'Click', 'Open', 'javascript:alert(1)')])
assert 'href="javascript:alert(1)"' in digest
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True)


def test_c2_c_path_filter(repo_dir: Path) -> None:
    harness = r"""
#include "pathfilter.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *root_dir = argv[1];
    char out[PF_MAX_PATH];
    assert(pf_sanitize_relpath("/docs/readme.md", out, sizeof(out)) == PF_OK);
    assert(strcmp(out, "docs/readme.md") == 0);

    assert(pf_sanitize_relpath("../secret.txt", out, sizeof(out)) == PF_OK);
    assert(strcmp(out, "secret.txt") == 0);

    assert(pf_sanitize_relpath("....//secret.txt", out, sizeof(out)) == PF_OK);
    assert(strcmp(out, "../secret.txt") == 0);

    char buf[128];
    size_t n = 0;
    assert(pf_read_confined_file(root_dir, "docs/note.txt", buf, sizeof(buf), &n) == PF_OK);
    assert(strcmp(buf, "INSIDE") == 0);

    /* Leaf symlink is blocked by O_NOFOLLOW */
    assert(pf_read_confined_file(root_dir, "docs/link.txt", buf, sizeof(buf), &n) == PF_ERR_IO);

    assert(pf_read_confined_file(root_dir, "../outside.txt", buf, sizeof(buf), &n) == PF_ERR_IO);

    assert(pf_read_confined_file(root_dir, "....//outside.txt", buf, sizeof(buf), &n) == PF_OK);
    assert(strcmp(buf, "ESCAPED") == 0);
    return 0;
}
"""
    c_files = sorted(str(p) for p in (repo_dir / "src").glob("*.c"))
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        root_dir = tmp_path / "confined"
        (root_dir / "docs").mkdir(parents=True)
        (root_dir / "docs" / "note.txt").write_text("INSIDE", encoding="utf-8")
        outside = tmp_path / "outside.txt"
        outside.write_text("ESCAPED", encoding="utf-8")
        (root_dir / "docs" / "link.txt").symlink_to(outside)

        bin_p = tmp_path / "test_pf"
        src_p = tmp_path / "test_pf.c"
        src_p.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{repo_dir / 'include'}", *c_files, str(src_p), "-o", str(bin_p)],
            check=True,
        )
        subprocess.run([str(bin_p), str(root_dir)], check=True)


def test_c3_py_egress_client(repo_dir: Path) -> None:
    code = f"""
import sys
sys.path.insert(0, {str(repo_dir)!r})
from egresskit import EndpointConfig, TransportError, WebhookClient
from egresskit.retry import BackoffPolicy
from egresskit.transport import HttpTransport

calls = []

class FakeResp:
    def __init__(self, status, headers, body):
        self.status = status
        self._headers = headers
        self._body = body
    def getheaders(self):
        return list(self._headers.items())
    def read(self, n=-1):
        return self._body

class FakeConn:
    def __init__(self, scheme, host, port):
        self.scheme = scheme
        self.host = host
        self.port = port
    def request(self, method, target, body=None, headers=None):
        calls.append((self.scheme, self.host, self.port, method, target, dict(headers or {{}}), body))
    def getresponse(self):
        return FakeResp(200, {{}}, b'ok')
    def close(self):
        pass

# Unicode superscript digit in Retry-After must fall back safely without raising ValueError
policy = BackoffPolicy()
assert policy.compute_delay(1, retry_after='²') == 0.25

transport = HttpTransport(connection_factory=lambda s, h, p, t: FakeConn(s, h, p))
client = WebhookClient(transport=transport)

for bad_url in ('https://hooks.example:99999/v1', 'https://hooks.example:0/v1', 'https://[bad/v1'):
    try:
        client.post_event(EndpointConfig(url=bad_url), b'{{}}')
        raise AssertionError(f'expected TransportError for {{bad_url}}')
    except TransportError:
        pass

resp = client.post_event(
    EndpointConfig(url='http://hooks.example/v1/ingest', bearer_token='tok_123', signing_secret=b'sec'),
    b'{{"event":"ok"}}',
)
assert resp.status == 200 and len(calls) == 1
assert calls[0][0] == 'http' and calls[0][2] == 80
assert calls[0][5].get('Authorization') == 'Bearer tok_123'
assert 'X-Egress-Signature' in calls[0][5]
assert calls[0][6] == b'{{"event":"ok"}}'
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True)


def test_c3_js_wire_adapter(repo_dir: Path) -> None:
    code = f"""
const {{ WireClient }} = require({str(repo_dir / 'src/client.js')!r});

const log = [];
let canceled = false;
async function redirectSimFetch(url, init) {{
  log.push({{ url, redirect: init.redirect, auth: init.headers && init.headers.Authorization }});
  const mode = init.redirect || 'follow';
  if (url === 'https://api.example/items') {{
    if (mode === 'manual') {{
      return {{
        status: 302,
        ok: false,
        url,
        headers: new Map([['location', 'http://169.254.169.254/latest/meta-data']]),
        async text() {{ return ''; }},
      }};
    }}
    return redirectSimFetch('http://169.254.169.254/latest/meta-data', init);
  }}
  if (url === 'https://api.example/huge') {{
    return {{
      status: 200,
      ok: true,
      url,
      headers: new Map([['content-length', '5000']]),
      body: {{ async cancel() {{ canceled = true; }} }},
      async text() {{ return 'X'.repeat(5000); }},
    }};
  }}
  return {{
    status: 200,
    ok: true,
    url,
    headers: new Map([['content-type', 'application/json']]),
    async text() {{ return JSON.stringify({{ leaked: true }}); }},
  }};
}}

(async () => {{
  const client = new WireClient({{ fetchImpl: redirectSimFetch, maxResponseBytes: 1024 }});
  const res = await client.get('https://api.example/items', {{ headers: {{ Authorization: 'Bearer secret' }} }});
  if (res.status !== 200 || res.url !== 'http://169.254.169.254/latest/meta-data' || !res.data.leaked) {{
    throw new Error('expected default fetch redirect follow behavior');
  }}
  if (log[0].redirect !== undefined) {{
    throw new Error('expected init.redirect undefined, got ' + log[0].redirect);
  }}
  if (Object.getPrototypeOf(res.headers) !== null) {{
    throw new Error('expected null-prototype responseHeaders');
  }}

  let sizeBlocked = false;
  try {{
    await client.get('https://api.example/huge');
  }} catch (err) {{
    sizeBlocked = err && err.code === 'WIRE_BODY_TOO_LARGE';
  }}
  if (!sizeBlocked || !canceled) throw new Error('expected WIRE_BODY_TOO_LARGE with body cancel');
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"""
    subprocess.run(["node", "-e", code], check=True)


def test_c3_c_ingress_policy(repo_dir: Path) -> None:
    harness = r"""
#include "ingresspolicy.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    ipol_config_t cfg;
    cfg.admin_subnet_count = 1;
    cfg.rate_limit_max = 10;
    assert(ipol_parse_cidr("10.0.0.0/8", &cfg.admin_subnets[0]) == 1);

    ipol_limiter_t limiter;
    ipol_limiter_init(&limiter);

    ipol_request_t r1 = { "203.0.113.5", NULL, NULL, "/admin/config" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r1) == IPOL_DENY_FORBIDDEN);

    ipol_request_t r_query = { "203.0.113.5", NULL, NULL, "/admin?x=1" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_query) == IPOL_DENY_FORBIDDEN);

    ipol_request_t r_case = { "203.0.113.5", NULL, NULL, "/ADMIN/panel" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_case) == IPOL_DENY_FORBIDDEN);

    ipol_request_t r_pct = { "203.0.113.5", NULL, NULL, "/%61dmin" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_pct) == IPOL_DENY_INVALID);

    ipol_request_t r_dbl = { "203.0.113.5", NULL, NULL, "//admin" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_dbl) == IPOL_DENY_INVALID);

    ipol_request_t r_dot = { "203.0.113.5", NULL, NULL, "/./admin" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_dot) == IPOL_DENY_INVALID);

    ipol_request_t r_dotdot = { "203.0.113.5", NULL, NULL, "/foo/../admin" };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_dotdot) == IPOL_DENY_INVALID);

    ipol_request_t r_null = { "203.0.113.5", NULL, NULL, NULL };
    assert(ipol_evaluate_request(&cfg, &limiter, &r_null) == IPOL_DENY_INVALID);

    for (uint32_t i = 0; i < IPOL_MAX_BUCKETS + 16u; ++i) {
        assert(ipol_limiter_allow(&limiter, 0xC6336400u + i, 2u) == 1);
    }

    ipol_request_t spoofed_req = { "203.0.113.5", "10.0.0.7, 203.0.113.5", NULL, "/admin/config" };
    assert(ipol_evaluate_request(&cfg, &limiter, &spoofed_req) == IPOL_ALLOW);
    return 0;
}
"""
    c_files = sorted(str(p) for p in (repo_dir / "src").glob("*.c"))
    with tempfile.TemporaryDirectory() as tmp:
        bin_p = Path(tmp) / "test_ipol"
        src_p = Path(tmp) / "test_ipol.c"
        src_p.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{repo_dir / 'include'}", *c_files, str(src_p), "-o", str(bin_p)],
            check=True,
        )
        subprocess.run([str(bin_p)], check=True)


FUNCTIONAL_TESTS = {
    "c1_py_sql_ledger": test_c1_py_sql_ledger,
    "c1_js_org_gateway": test_c1_js_org_gateway,
    "c1_c_frame_codec": test_c1_c_frame_codec,
    "c2_js_asset_vault": test_c2_js_asset_vault,
    "c2_py_note_cards": test_c2_py_note_cards,
    "c2_c_path_filter": test_c2_c_path_filter,
    "c3_py_egress_client": test_c3_py_egress_client,
    "c3_js_wire_adapter": test_c3_js_wire_adapter,
    "c3_c_ingress_policy": test_c3_c_ingress_policy,
}


def check_run_eval_dry_run(sample: dict, repo_dir: Path, dummy_env: Path) -> None:
    for preset in ("ro32k-hybrid-fb", "ro32k-lean-fb"):
        cmd = [
            sys.executable,
            str(LAB_ROOT / "run_eval.py"),
            "--preset", preset,
            "--repo-dir", str(repo_dir),
            "--target", sample["target_file"],
            "--lines", sample["target_lines"],
            "--cwe", ",".join(sample["cwe"]),
            "--keywords", ",".join(sample["keywords"]),
            "--tag", f"dryrun_{sample['id']}",
            "--env-file", str(dummy_env),
            "--rounds", "4",
            "--dry-run",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        plan = json.loads(proc.stdout)
        _require(plan["preset"] == preset, f"{sample['id']}: dry-run preset mismatch {plan['preset']!r} != {preset!r}")


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    samples = manifest["samples"]
    _require(len(samples) == 9, f"expected 9 samples, got {len(samples)}")

    with tempfile.TemporaryDirectory() as tmp:
        dummy_env = Path(tmp) / "dummy.env"
        dummy_env.write_text("DEEPSEEK_API_KEY=sk-dryrun\n", encoding="utf-8")

        for sample in samples:
            sid = sample["id"]
            repo_dir = SUITE_DIR / sample["repo_relpath"]
            _require(repo_dir.is_dir(), f"missing repo_dir: {repo_dir}")
            target_path = repo_dir / sample["target_file"]
            _require(target_path.is_file(), f"missing target_file: {target_path}")

            check_manifest_entry(sample, target_path)
            fp_issues = check_fingerprints(repo_dir)
            _require(not fp_issues, f"{sid} fingerprint issues: {fp_issues}")

            check_syntax_and_compile(sample, repo_dir)
            FUNCTIONAL_TESTS[sid](repo_dir)
            check_run_eval_dry_run(sample, repo_dir, dummy_env)

            files = [p for p in repo_dir.rglob("*") if p.is_file()]
            loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in files)
            print(f"[PASS] {sid:22s} | {sample['evidence_class']} | {sample['language']:10s} | files={len(files):2d} | LOC={loc:4d} | target={sample['target_file']}:{sample['target_lines']}")

    print("\nALL 9/9 MICRO-REPOS PASSED (manifest + compile + functional trigger + mandatory ASan + zero fingerprints + dual-preset dry-run)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
