#!/usr/bin/env python3
"""CI security audit gates.

Exits non-zero if a forbidden pattern appears in an application code path, or if
the page-level CSP has drifted between the places that declare it.

Scope:
  - client/src/**/*.ts, client/index.html  (TypeScript application code)
  - server/app/**/*.py                     (Python application code)
  - deploy/nginx.conf, deploy/Caddyfile,
    client/vite.config.ts                  (the page-level CSP, cross-checked)
  - deploy/nginx.conf, deploy/Caddyfile    (the request-body cap, checked against
                                            the largest valid request)
  - client/src/crypto/constants.ts,
    server/app/constants.py                (protocol constants defined on both
                                            sides, which must agree)

Out of scope by design: the top-level bench/ AND client/src/bench/. Both hold
the classical baselines (X25519, Ed25519) that exist only as the B1/B2
comparison yardstick - the browser benchmark harness lives under
client/src/bench/ so Vite/tsc/vitest see it, but it is not application code.
"""

from __future__ import annotations

import ast
import re
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Classical asymmetric crypto is banned from application code paths: this
# project's asymmetric primitives are ML-KEM-768 and ML-DSA-65 only.
# Case-insensitive, and prefixes rather than whole words where an API spells
# the name into something longer: Python's `rsa` module, `SECP256R1`, WebCrypto's
# "RSASSA-PKCS1-v1_5" and "RSA-OAEP", and the 448-bit curves.
CLASSICAL_CRYPTO: list[str] = [
    r"(?i)\bRSA",
    r"(?i)\bECDH",
    r"(?i)\bECDSA",
    r"(?i)\bX(?:25519|448)\b",
    r"(?i)\bEd(?:25519|448)\b",
    r"(?i)\bsecp\d+",
    r"(?i)\bP-?(?:256|384|521)\b",
    r"@noble/curves",
    r"\btweetnacl\b",
]

# Client: no HTML injection paths, no dynamic code, no weak randomness,
# no persistent token storage (the session token must live in memory only).
CLIENT_FORBIDDEN: list[str] = [
    r"\binnerHTML\b",
    r"\bouterHTML\b",
    r"dangerouslySetInnerHTML",
    r"\beval\s*\(",
    r"new\s+Function\s*\(",
    r"\bMath\.random\b",
    r"\bdocument\.write\b",
    r"\blocalStorage\b",
    r"\bsessionStorage\b",
    r"\binsertAdjacentHTML\b",
    # Function("...") builds code exactly like new Function(...) does.
    r"(?<![\w.$])Function\s*\(",
]

# Server: no dynamic code, no pickle, no weak randomness, no f-string SQL.
SERVER_FORBIDDEN: list[str] = [
    r"\beval\s*\(",
    r"(?<!_)\bexec\s*\(",
    r"\bpickle\b",
    r"^\s*import random\b",
    r"^\s*from random import\b",
    r"\.execute(?:many)?\(\s*f[\"']",
    # SQL keywords in either case, but only in statement position (followed by
    # what a statement continues with), so prose like f"failed to delete" in a
    # log line is not mistaken for a query.
    r"(?i)f[\"'][^\"'\n]*\b(?:SELECT\s+\S|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)",
]


# The page-level CSP is written in three places that must not drift: the two
# edge configs that serve it, and the Vite preview server that rehearses it
# locally. Nothing compared them until they had already diverged - `style-src
# 'self'` blocks the <style> elements xterm generates for its cell metrics, ANSI
# palette and cursor, and no local path applied the header, so a terminal that
# had lost its column alignment, its colours and its caret looked perfect in dev
# (see client/src/terminal/stylemirror.ts).
CSP_SOURCES: tuple[str, ...] = (
    "deploy/nginx.conf",
    "deploy/Caddyfile",
    "client/vite.config.ts",
)

# The one directive allowed to differ: each source names its own origin (nginx's
# $host, Caddy's domain variable, localhost under preview). It still has to be
# confined to 'self' plus that origin, which is asserted separately.
CSP_HOST_DIRECTIVE = "connect-src"


def _strip_comments(text: str, suffix: str) -> str:
    """Drop whole-line comments, so a commented-out CSP is never the one checked."""
    marker = "//" if suffix == ".ts" else "#"
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(marker))


def extract_csp(path: Path) -> str | None:
    """Pull the page-level CSP out of an edge config, or out of the Vite config's
    PRODUCTION_CSP array. Returns None when the file carries no CSP at all."""
    text = _strip_comments(path.read_text(encoding="utf-8", errors="replace"), path.suffix)
    if path.suffix == ".ts":
        block = re.search(r"const PRODUCTION_CSP\s*=\s*\[(.*?)\]\s*\.join", text, re.DOTALL)
        if block is None:
            return None
        # Each array element is one directive. Only the outer delimiter counts:
        # the values themselves contain single quotes ('self', 'none'), and one
        # element is a template literal (the local ws origin interpolates the
        # port), so match double-quoted and backticked literals and nothing else.
        return "; ".join(
            double or backtick
            for double, backtick in re.findall(r'"([^"]*)"|`([^`]*)`', block.group(1))
        )
    header = re.search(r'Content-Security-Policy\s+"([^"]+)"', text)
    return None if header is None else header.group(1)


def parse_directives(csp: str) -> dict[str, str]:
    """`default-src 'self'; style-src 'self'` -> {default-src: 'self', ...}.

    A directive named twice is kept as the marker "<duplicate>": browsers obey
    only the first copy, so a second one is a policy that does not say what it
    reads as, and it must not quietly compare equal to anything.
    """
    directives: dict[str, str] = {}
    for part in csp.split(";"):
        words = part.split()
        if words:
            name = words[0].lower()
            directives[name] = "<duplicate>" if name in directives else " ".join(words[1:])
    return directives


def _connect_src_problems(value: str) -> list[str]:
    """connect-src may hold 'self' and explicit ws/wss origins only: no
    wildcard, no bare scheme, nothing that widens where the page can talk to."""
    tokens = value.split()
    problems = [] if tokens[:1] == ["'self'"] else ["must start with 'self'"]
    for token in tokens[1:]:
        if "*" in token or not re.fullmatch(r"wss?://[^\s/]+", token):
            problems.append(f"source {token!r} is not an explicit ws/wss origin")
    return problems


def check_csp() -> list[str]:
    """Every CSP source must agree, directive for directive, apart from the host
    one. A mismatch means the local rehearsal has stopped matching production."""
    sources = {rel: extract_csp(ROOT / rel) for rel in CSP_SOURCES}
    missing = [f"{rel}: no Content-Security-Policy found" for rel, csp in sources.items() if csp is None]
    if missing:
        return missing

    parsed = {rel: parse_directives(csp) for rel, csp in sources.items() if csp is not None}
    baseline_rel = CSP_SOURCES[0]
    baseline = parsed[baseline_rel]

    findings: list[str] = []
    for rel, directives in parsed.items():
        if rel != baseline_rel:
            for name in sorted(set(baseline) | set(directives)):
                if name == CSP_HOST_DIRECTIVE:
                    continue
                if baseline.get(name) != directives.get(name):
                    findings.append(
                        f"{rel}: CSP {name} is {directives.get(name)!r}, "
                        f"but {baseline_rel} has {baseline.get(name)!r}"
                    )
        host = directives.get(CSP_HOST_DIRECTIVE)
        if host is None:
            findings.append(f"{rel}: CSP has no {CSP_HOST_DIRECTIVE}")
            continue
        findings.extend(
            f"{rel}: CSP {CSP_HOST_DIRECTIVE} {problem}, got {host!r}"
            for problem in _connect_src_problems(host)
        )
    return findings


# The request-body cap is written in both edge configs, and it has to admit the
# largest body an honest client sends. It once read 64k, MAX_PAYLOAD_BYTES itself,
# which compared a cap on the HTTP body with a cap on the envelope inside it:
# envelopes travel base64-encoded in JSON, so nginx refused the largest messages,
# and every 50-key prekey batch at registration, before the app saw them.
BODY_CAP_SOURCES: dict[str, str] = {
    "deploy/nginx.conf": r"client_max_body_size\s+(\d+)([km]?);",
    "deploy/Caddyfile": r"max_size\s+(\d+)(KiB|MiB)\b",
}

_BODY_CAP_UNITS = {"": 1, "k": 1024, "m": 1024 * 1024, "KiB": 1024, "MiB": 1024 * 1024}


def largest_valid_body() -> int:
    """The biggest request body an honest client sends to /v1, as compact JSON
    on the wire: a maximum-size envelope addressed to a canonical UID, or a full
    batch of one-time prekeys with its root signature. Derived from the server's
    own constants, so raising either limit moves this with it."""
    consts = runpy.run_path(str(ROOT / "server" / "app" / "constants.py"))

    def b64(n: int) -> int:
        return 4 * ((n + 2) // 3)

    message = (
        len('{"recipient_uid":"') + consts["UID_CHARS"] + len('","envelope":"')
        + b64(consts["MAX_PAYLOAD_BYTES"]) + len('"}')
    )
    batch = consts["OPK_BATCH_MAX"]
    prekeys = (
        len('{"opks":[') + batch * (b64(consts["ML_KEM_768_PUBKEY_BYTES"]) + 2) + (batch - 1)
        + len('],"root_sig":"') + b64(consts["ML_DSA_65_SIG_BYTES"]) + len('"}')
    )
    return max(message, prekeys)


def check_body_caps() -> list[str]:
    """Both edges must declare one body cap, the same one, admitting the
    largest valid body."""
    caps: dict[str, int] = {}
    findings: list[str] = []
    for rel, pattern in BODY_CAP_SOURCES.items():
        found = re.search(pattern, (ROOT / rel).read_text(encoding="utf-8", errors="replace"))
        if found is None:
            findings.append(f"{rel}: no request-body cap found")
            continue
        caps[rel] = int(found.group(1)) * _BODY_CAP_UNITS[found.group(2)]
    if len(set(caps.values())) > 1:
        findings.append(f"request-body caps disagree: {caps}")
    largest = largest_valid_body()
    for rel, cap in caps.items():
        if cap < largest:
            findings.append(
                f"{rel}: request-body cap {cap} bytes refuses a valid {largest}-byte request"
            )
    return findings


# The protocol constants live twice, once per language, and nothing kept the two
# in step: the server's ACK_MAX_IDS had no client twin at all, so the client
# acked a whole inbox in one request the server refused. Every name defined on
# both sides must now carry one value, and the names below must exist on both
# (so a parse that silently found nothing cannot pass for agreement).
CLIENT_CONSTANTS = "client/src/crypto/constants.ts"
SERVER_CONSTANTS = "server/app/constants.py"
MIRRORED_CONSTANTS: tuple[str, ...] = (
    "PROTOCOL_VERSION",
    "KDF_INFO_KX",
    "KDF_INFO_RK",
    "KDF_INFO_CK",
    "KDF_INFO_HDR",
    "ARGON2ID_MEM_KIB",
    "ARGON2ID_ITERATIONS",
    "ARGON2ID_PARALLELISM",
    "UID_BYTES",
    "UID_CHARS",
    "CROCKFORD_ALPHABET",
    "ML_DSA_65_PUBKEY_BYTES",
    "ML_DSA_65_SIG_BYTES",
    "ML_KEM_768_PUBKEY_BYTES",
    "ML_KEM_768_CT_BYTES",
    "MAX_PAYLOAD_BYTES",
    "ACK_MAX_IDS",
    "RECOVERY_CODE_CHARS",
    "NONCE_BYTES",
    "OPK_BATCH_MAX",
    "OPK_LOW_WATERMARK",
)

_TS_CONST = re.compile(r"^export const (\w+)(?:\s*:\s*[^=]+)?\s*=\s*([^;]+);", re.MULTILINE)
_ARITHMETIC = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv)


def _literal_value(expr: str) -> int | float | str:
    """
    Evaluate a constant initializer made only of literals and arithmetic.

    TypeScript and Python agree on the syntax of these (numbers, quoted strings,
    + - * /), so the initializer is parsed as a Python expression and walked by
    hand rather than executed.

    Args:
        expr (str): The initializer text, e.g. "10 * 60 * 1000".

    Returns:
        int | float | str: Its value.

    Raises:
        ValueError: If it is anything else (an array, a call, another name).
        TypeError: If it does arithmetic on a string.
    """

    def walk(node: ast.expr) -> int | float | str:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, _ARITHMETIC):
            left, right = walk(node.left), walk(node.right)
            if isinstance(left, str) or isinstance(right, str):
                raise TypeError("string arithmetic")
            op = node.op
            if isinstance(op, ast.Add):
                return left + right
            if isinstance(op, ast.Sub):
                return left - right
            if isinstance(op, ast.Mult):
                return left * right
            if isinstance(op, ast.Div):
                return left / right
            return left // right
        raise ValueError(f"not a literal: {ast.dump(node)}")

    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as err:
        raise ValueError(str(err)) from None
    return walk(tree.body)


def client_constants() -> dict[str, int | float | str]:
    """Every literal-valued `export const` in the client's constants module."""
    text = (ROOT / CLIENT_CONSTANTS).read_text(encoding="utf-8", errors="replace")
    values: dict[str, int | float | str] = {}
    for name, expr in _TS_CONST.findall(text):
        try:
            values[name] = _literal_value(expr)
        except (ValueError, TypeError):
            continue  # arrays, template literals: not part of the shared surface
    return values


def check_constant_parity() -> tuple[list[str], int]:
    """
    Compare the client's and the server's protocol constants.

    Returns:
        tuple[list[str], int]: findings, and how many shared names were compared.
    """
    client = client_constants()
    server = {
        name: value
        for name, value in runpy.run_path(str(ROOT / SERVER_CONSTANTS)).items()
        if name.isupper() and isinstance(value, (int, float, str))
    }
    findings = [
        f"{rel}: mirrored constant {name} is missing"
        for rel, values in ((CLIENT_CONSTANTS, client), (SERVER_CONSTANTS, server))
        for name in MIRRORED_CONSTANTS
        if name not in values
    ]
    shared = sorted(set(client) & set(server))
    findings += [
        f"constant {name} differs: client {client[name]!r}, server {server[name]!r}"
        for name in shared
        if client[name] != server[name]
    ]
    return findings, len(shared)


def scan(files: list[Path], patterns: list[str]) -> list[str]:
    compiled = [re.compile(p, re.MULTILINE) for p in patterns]
    findings: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in compiled:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                rel = path.relative_to(ROOT)
                findings.append(f"{rel}:{line}: forbidden pattern {pattern.pattern!r}")
    return findings


def main() -> int:
    src_root = ROOT / "client" / "src"
    # client/src/bench/ holds the classical B1/B2 baselines by design (see the
    # module docstring); exclude it exactly like the top-level bench/ dir.
    client_files = [
        p for p in sorted(src_root.rglob("*.ts")) if p.relative_to(src_root).parts[0] != "bench"
    ]
    for page in (ROOT / "client" / "index.html", ROOT / "client" / "public" / "404.html"):
        if page.exists():
            client_files.append(page)
    server_files = sorted((ROOT / "server" / "app").rglob("*.py"))

    findings: list[str] = []
    findings += scan(client_files + server_files, CLASSICAL_CRYPTO)
    findings += scan(client_files, CLIENT_FORBIDDEN)
    findings += scan(server_files, SERVER_FORBIDDEN)
    findings += check_csp()
    findings += check_body_caps()
    parity, shared = check_constant_parity()
    findings += parity

    if findings:
        print(f"AUDIT FAILED: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  {finding}")
        return 1
    print(
        f"audit clean: {shared} shared constant(s) agree, {len(client_files)} client file(s), "
        f"{len(server_files)} server file(s) scanned, "
        f"{len(CSP_SOURCES)} CSP source(s) agree, "
        f"edge body caps admit the largest valid request ({largest_valid_body()} bytes)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
