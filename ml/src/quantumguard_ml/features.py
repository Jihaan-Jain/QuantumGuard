"""Feature extraction for masked-algorithm prediction.

The same function builds features for training examples (algorithm known, then hidden) and for unresolved
call sites (algorithm unknown), so the model never sees information at training time that it would not have
at prediction time. Every string literal that names an algorithm is replaced with <ALG>.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from quantumguard_discovery.algorithms import classify

WINDOW = 4  # lines before/after the call site

_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_IDENT = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_JAVA_IMPORT = re.compile(r"^\s*import\s+(static\s+)?([\w.]+)")
_PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import\s+([\w, ]+)|import\s+([\w., ]+))")
_CRYPTO_IMPORT = re.compile(r"(security|crypto|cipher|ssl|jwt|jose|hash|hmac|key|cert|bouncycastle|nacl|paramiko)",
                            re.I)


def mask_strings(line: str) -> str:
    def repl(m: re.Match) -> str:
        body = m.group(0)[1:-1]
        return " <ALG> " if classify(body) is not None else " " + body + " "
    return _STRING.sub(repl, line)


def words(text: str) -> list[str]:
    """Split identifiers: KeyPairGenerator -> key pair generator, RSA_KEY -> rsa key, numbers kept."""
    out = []
    for tok in re.split(r"[^A-Za-z0-9<>]+", text):
        if not tok:
            continue
        if tok == "<ALG>":
            out.append("<alg>")
            continue
        out.extend(w.lower() for w in _IDENT.findall(tok))
    return out


@dataclass(frozen=True)
class Site:
    """Everything known about a call site except the algorithm itself."""
    language: str
    api: str
    path: str
    symbol: str
    call_line: str
    window: list[str]
    imports: list[str]


def site_from_source(language: str, api: str, path: str, symbol: str | None, lines: list[str], line_no: int) -> Site:
    i = line_no - 1
    lo, hi = max(0, i - WINDOW), min(len(lines), i + WINDOW + 1)
    window = [mask_strings(l) for k, l in enumerate(lines[lo:hi], start=lo) if k != i]
    imports = []
    for l in lines[:400]:
        m = _JAVA_IMPORT.match(l) if language == "java" else _PY_IMPORT.match(l)
        if m:
            mod = " ".join(g for g in m.groups() if g and g.strip() != "static")
            if _CRYPTO_IMPORT.search(mod):
                imports.append(mod)
    call = mask_strings(lines[i]) if 0 <= i < len(lines) else ""
    return Site(language, api, path, symbol or "", call, window, imports)


def to_text(site: Site, use_call=True, use_context=True, use_imports=True, use_symbol=True, use_path=True) -> str:
    """Field-prefixed bag of tokens. Field toggles exist for ablation studies."""
    toks = [f"api:{site.api}", f"lang:{site.language}"]
    if use_call:
        call_words = [w for w in words(site.call_line) if w not in words(site.api)]
        toks += [f"call:{w}" for w in call_words]
    if use_context:
        toks += [f"ctx:{w}" for l in site.window for w in words(l)]
    if use_imports:
        toks += [f"imp:{w}" for l in site.imports for w in words(l.split(".")[-1] if site.language == "java" else l)]
    if use_symbol:
        toks += [f"sym:{w}" for w in words(site.symbol)]
    if use_path:
        toks += [f"path:{w}" for w in words(site.path.rsplit("/", 1)[-1])]
    return " ".join(toks)


# ---- label space ----
_GROUPS = {
    "RSA": "RSA",
    **dict.fromkeys(["EC", "ECDSA", "ECDH", "ECIES", "Ed25519", "Ed448", "EdDSA", "X25519", "X448", "XDH"], "ECC"),
    **dict.fromkeys(["DSA", "DH", "DSA/ECDSA"], "DSA_DH"),
    **dict.fromkeys(["AES", "ChaCha20", "ChaCha20-Poly1305", "Camellia", "ARIA", "SEED"], "SYM_MODERN"),
    **dict.fromkeys(["DES", "3DES", "RC2", "RC4", "Blowfish"], "SYM_LEGACY"),
    **dict.fromkeys(["SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-224", "SHA3-256",
                     "SHA3-384", "SHA3-512", "BLAKE2b", "BLAKE2s", "RIPEMD-160", "Whirlpool"], "HASH_MODERN"),
    **dict.fromkeys(["MD2", "MD4", "MD5", "SHA-1"], "HASH_LEGACY"),
    **dict.fromkeys(["HMAC", "PBKDF2"], "MAC_KDF"),
    "TLS": "TLS",
    **dict.fromkeys(["ML-KEM", "ML-DSA", "SLH-DSA", "Kyber", "Dilithium", "SPHINCS+"], "PQC"),
}
QUANTUM_VULNERABLE_GROUPS = {"RSA", "ECC", "DSA_DH"}


def label_group(algorithm: str | None) -> str | None:
    return _GROUPS.get(algorithm or "")
