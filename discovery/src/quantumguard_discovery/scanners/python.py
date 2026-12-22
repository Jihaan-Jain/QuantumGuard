"""Python scanner: stdlib `ast` + `tokenize`. Repository code is parsed, never imported or executed."""
from __future__ import annotations

import ast
import io
import warnings
import tokenize
from dataclasses import dataclass

from ..algorithms import COMMENT_ALGORITHM_RE, AlgorithmInfo, Primitive, QuantumStatus, classify, normalize_curve
from ..models import CodeContext, Finding, Operation, Resolution, UsageKind
from ..repo import RepoFile

C = "cryptography.hazmat.primitives"
A = f"{C}.asymmetric"

CRYPTO_MODULES = {"cryptography", "Crypto", "Cryptodome", "hashlib", "hmac", "ssl", "jwt", "jose", "OpenSSL",
                  "paramiko", "nacl", "ecdsa", "rsa", "oqs"}


@dataclass(frozen=True)
class Rule:
    alg: str | None                   # fixed algorithm implied by the API (None -> from argument)
    op: Operation
    key_size: tuple[int, str] | None = None   # (positional index, keyword)
    alg_arg: tuple[int, str] | None = None
    curve_arg: tuple[int, str] | None = None
    mode_arg: tuple[int, str] | None = None
    padding: str | None = None
    primitive: Primitive | None = None
    unresolved_ok: bool = False       # API does not fix an algorithm (e.g. load_pem_private_key)
    default_alg: str | None = None    # library default when argument omitted
    note: str | None = None


RULES: dict[str, Rule] = {
    # pyca/cryptography
    f"{A}.rsa.generate_private_key": Rule("RSA", Operation.KEYGEN, key_size=(1, "key_size")),
    f"{A}.rsa.RSAPublicNumbers": Rule("RSA", Operation.KEY_IMPORT),
    f"{A}.rsa.RSAPrivateNumbers": Rule("RSA", Operation.KEY_IMPORT),
    f"{A}.ec.generate_private_key": Rule("EC", Operation.KEYGEN, curve_arg=(0, "curve")),
    f"{A}.ec.derive_private_key": Rule("EC", Operation.KEYGEN, curve_arg=(1, "curve")),
    f"{A}.ec.ECDSA": Rule("ECDSA", Operation.SIGNATURE),
    f"{A}.ec.ECDH": Rule("ECDH", Operation.KEY_AGREEMENT),
    f"{A}.dsa.generate_private_key": Rule("DSA", Operation.KEYGEN, key_size=(0, "key_size")),
    f"{A}.dh.generate_parameters": Rule("DH", Operation.KEYGEN, key_size=(1, "key_size")),
    f"{A}.ed25519.Ed25519PrivateKey.generate": Rule("Ed25519", Operation.KEYGEN),
    f"{A}.ed25519.Ed25519PrivateKey.from_private_bytes": Rule("Ed25519", Operation.KEY_IMPORT),
    f"{A}.ed448.Ed448PrivateKey.generate": Rule("Ed448", Operation.KEYGEN),
    f"{A}.x25519.X25519PrivateKey.generate": Rule("X25519", Operation.KEYGEN),
    f"{A}.x448.X448PrivateKey.generate": Rule("X448", Operation.KEYGEN),
    f"{A}.padding.OAEP": Rule("RSA", Operation.CIPHER, padding="OAEP", primitive=Primitive.PKE),
    f"{A}.padding.PSS": Rule("RSA", Operation.SIGNATURE, padding="PSS", primitive=Primitive.SIGNATURE),
    f"{A}.padding.PKCS1v15": Rule("RSA", Operation.NONE, padding="PKCS1v1.5",
                                  note="PKCS#1 v1.5 padding (signature or encryption)"),
    f"{C}.hmac.HMAC": Rule("HMAC", Operation.MAC, alg_arg=(1, "algorithm")),
    f"{C}.serialization.load_pem_private_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    f"{C}.serialization.load_der_private_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    f"{C}.serialization.load_ssh_private_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    f"{C}.serialization.load_pem_public_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    f"{C}.serialization.load_der_public_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    f"{C}.serialization.load_ssh_public_key": Rule(None, Operation.KEY_IMPORT, unresolved_ok=True),
    "cryptography.x509.load_pem_x509_certificate": Rule(None, Operation.CERTIFICATE_LOAD, unresolved_ok=True),
    "cryptography.x509.load_der_x509_certificate": Rule(None, Operation.CERTIFICATE_LOAD, unresolved_ok=True),
    "cryptography.fernet.Fernet": Rule("AES", Operation.CIPHER, note="Fernet = AES-128-CBC + HMAC-SHA256"),
    f"{C}.ciphers.aead.AESGCM": Rule("AES-GCM", Operation.CIPHER),
    f"{C}.ciphers.aead.ChaCha20Poly1305": Rule("ChaCha20-Poly1305", Operation.CIPHER),
    # stdlib
    "hashlib.new": Rule(None, Operation.DIGEST, alg_arg=(0, "name")),
    "hashlib.pbkdf2_hmac": Rule(None, Operation.KEY_DERIVATION, alg_arg=(0, "hash_name")),
    "hmac.new": Rule("HMAC", Operation.MAC, alg_arg=(2, "digestmod")),
    "hmac.digest": Rule("HMAC", Operation.MAC, alg_arg=(2, "digest")),
    "ssl.create_default_context": Rule("TLS", Operation.TLS),
    "ssl.SSLContext": Rule(None, Operation.TLS, alg_arg=(0, "protocol"), default_alg="TLS"),
    "ssl.wrap_socket": Rule("TLS", Operation.TLS, note="ssl.wrap_socket is deprecated/removed"),
    # PyCryptodome (Cryptodome.* is normalised to Crypto.*)
    "Crypto.PublicKey.RSA.generate": Rule("RSA", Operation.KEYGEN, key_size=(0, "bits")),
    "Crypto.PublicKey.RSA.construct": Rule("RSA", Operation.KEY_IMPORT),
    "Crypto.PublicKey.RSA.import_key": Rule("RSA", Operation.KEY_IMPORT),
    "Crypto.PublicKey.RSA.importKey": Rule("RSA", Operation.KEY_IMPORT),
    "Crypto.PublicKey.ECC.generate": Rule("EC", Operation.KEYGEN, curve_arg=(99, "curve")),
    "Crypto.PublicKey.ECC.import_key": Rule("EC", Operation.KEY_IMPORT),
    "Crypto.PublicKey.DSA.generate": Rule("DSA", Operation.KEYGEN, key_size=(0, "bits")),
    "Crypto.Cipher.PKCS1_OAEP.new": Rule("RSA", Operation.CIPHER, padding="OAEP", primitive=Primitive.PKE),
    "Crypto.Cipher.PKCS1_v1_5.new": Rule("RSA", Operation.CIPHER, padding="PKCS1v1.5", primitive=Primitive.PKE),
    "Crypto.Signature.pkcs1_15.new": Rule("RSA", Operation.SIGNATURE, padding="PKCS1v1.5",
                                          primitive=Primitive.SIGNATURE),
    "Crypto.Signature.pss.new": Rule("RSA", Operation.SIGNATURE, padding="PSS", primitive=Primitive.SIGNATURE),
    "Crypto.Signature.DSS.new": Rule("DSA/ECDSA", Operation.SIGNATURE,
                                     note="DSS covers DSA or ECDSA depending on key type"),
    "Crypto.Signature.eddsa.new": Rule("EdDSA", Operation.SIGNATURE),
    "Crypto.Cipher.AES.new": Rule("AES", Operation.CIPHER, mode_arg=(1, "mode")),
    "Crypto.Cipher.DES.new": Rule("DES", Operation.CIPHER, mode_arg=(1, "mode")),
    "Crypto.Cipher.DES3.new": Rule("3DES", Operation.CIPHER, mode_arg=(1, "mode")),
    "Crypto.Cipher.ARC4.new": Rule("RC4", Operation.CIPHER),
    "Crypto.Cipher.Blowfish.new": Rule("Blowfish", Operation.CIPHER, mode_arg=(1, "mode")),
    "Crypto.Cipher.ChaCha20_Poly1305.new": Rule("ChaCha20-Poly1305", Operation.CIPHER),
    # JWT: PyJWT / python-jose (both default to HS256 on encode)
    "jwt.encode": Rule(None, Operation.JWT, alg_arg=(2, "algorithm"), default_alg="HS256"),
    "jwt.decode": Rule(None, Operation.JWT, alg_arg=(99, "algorithms")),
    "jose.jwt.encode": Rule(None, Operation.JWT, alg_arg=(2, "algorithm"), default_alg="HS256"),
    "jose.jwt.decode": Rule(None, Operation.JWT, alg_arg=(99, "algorithms")),
    # others
    "rsa.newkeys": Rule("RSA", Operation.KEYGEN, key_size=(0, "nbits")),
    "paramiko.RSAKey.generate": Rule("RSA", Operation.KEYGEN, key_size=(0, "bits")),
    "paramiko.ECDSAKey.generate": Rule("ECDSA", Operation.KEYGEN),
    "nacl.signing.SigningKey.generate": Rule("Ed25519", Operation.KEYGEN),
    "nacl.public.PrivateKey.generate": Rule("X25519", Operation.KEYGEN),
    "ecdsa.SigningKey.generate": Rule("ECDSA", Operation.KEYGEN, curve_arg=(99, "curve")),
}

# Families of APIs where the class/function name *is* the algorithm.
PREFIX_RULES: list[tuple[str, Operation]] = [
    (f"{C}.hashes.", Operation.DIGEST),
    (f"{C}.ciphers.algorithms.", Operation.CIPHER),
    ("hashlib.", Operation.DIGEST),
]
_KEY_METHODS = {"sign", "verify", "encrypt", "decrypt"}
_HASHLIB_NON_ALG = {"new", "pbkdf2_hmac", "scrypt", "file_digest", "algorithms_available", "algorithms_guaranteed"}

_SSL_PROTOCOLS = {
    "PROTOCOL_TLS": "TLS", "PROTOCOL_SSLv23": "TLS", "PROTOCOL_TLS_CLIENT": "TLS", "PROTOCOL_TLS_SERVER": "TLS",
    "PROTOCOL_TLSv1": "TLSv1", "PROTOCOL_TLSv1_1": "TLSv1.1", "PROTOCOL_TLSv1_2": "TLSv1.2",
    "PROTOCOL_SSLv2": "SSLv2", "PROTOCOL_SSLv3": "SSLv3",
}


def _const(node: ast.AST) -> object:
    return node.value if isinstance(node, ast.Constant) else None


class PythonScanner:
    language = "python"

    def scan(self, f: RepoFile, text: str, context: CodeContext) -> list[Finding]:
        with warnings.catch_warnings():   # warnings about the scanned code are not ours to print
            warnings.simplefilter("ignore")
            tree = ast.parse(text, filename=f.rel_path)   # SyntaxError handled by the engine
        return _FileScan(f, text, tree, context).run()


class _FileScan:
    def __init__(self, f: RepoFile, text: str, tree: ast.Module, context: CodeContext):
        self.f, self.text, self.tree, self.context = f, text, tree, context
        self.lines = text.splitlines()
        self.imports: dict[str, str] = {}
        self.assigns: dict[str, list[ast.AST]] = {}
        self.parents: dict[int, ast.AST] = {}
        self.findings: list[Finding] = []
        self.hash_hint: dict[int, str] = {}

    def run(self) -> list[Finding]:
        for node in ast.walk(self.tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
            if isinstance(node, ast.Import):
                self._import(node)
            elif isinstance(node, ast.ImportFrom):
                self._import_from(node)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.assigns.setdefault(node.targets[0].id, []).append(node.value)

        consumed: set[int] = set()
        for node in ast.walk(self.tree):     # BFS: outer calls are seen before their arguments
            if isinstance(node, ast.Call) and id(node) not in consumed:
                self._call(node, consumed)
        self._comments()
        return self.findings

    # ----- imports -----
    @staticmethod
    def _norm(mod: str) -> str:
        return "Crypto" + mod[len("Cryptodome"):] if mod.startswith("Cryptodome") else mod

    def _import(self, node: ast.Import) -> None:
        mods = []
        for a in node.names:
            mod = self._norm(a.name)
            if a.asname:
                self.imports[a.asname] = mod
            else:
                top = a.name.split(".")[0]
                self.imports[top] = self._norm(top)
            mods.append(a.name)
        self._import_finding(node, mods)

    def _import_from(self, node: ast.ImportFrom) -> None:
        if node.level or not node.module:
            return
        mod = self._norm(node.module)
        for a in node.names:
            self.imports[a.asname or a.name] = f"{mod}.{a.name}"
        self._import_finding(node, [node.module + "." + a.name for a in node.names])

    def _import_finding(self, node: ast.stmt, mods: list[str]) -> None:
        crypto = [m for m in mods if m.split(".")[0] in CRYPTO_MODULES]
        if crypto:
            self._new(node, "python.import.crypto", UsageKind.IMPORT, api=", ".join(crypto))

    # ----- resolution -----
    def qualname(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.imports.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.qualname(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def resolve(self, node: ast.AST | None, depth: int = 0) -> tuple[object, Resolution]:
        if node is None or depth > 5:
            return None, Resolution.UNRESOLVED
        v = _const(node)
        if v is not None:
            return v, Resolution.LITERAL
        if isinstance(node, ast.Name) and node.id not in self.imports:
            cands = self.assigns.get(node.id, [])
            vals = set()
            for c in cands:
                cv, _ = self.resolve(c, depth + 1)
                if cv is None or isinstance(cv, list):
                    return None, Resolution.UNRESOLVED
                vals.add(cv)
            if len(vals) == 1:
                return vals.pop(), Resolution.CONSTANT
        if isinstance(node, (ast.List, ast.Tuple)):
            out = []
            res = Resolution.LITERAL
            for e in node.elts:
                ev, er = self.resolve(e, depth + 1)
                if ev is None:
                    return None, Resolution.UNRESOLVED
                if er == Resolution.CONSTANT:
                    res = er
                out.append(ev)
            return out, res
        return None, Resolution.UNRESOLVED

    @staticmethod
    def _arg(call: ast.Call, spec: tuple[int, str] | None) -> ast.AST | None:
        if spec is None:
            return None
        pos, kw = spec
        for k in call.keywords:
            if k.arg == kw:
                return k.value
        if pos < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args[: pos + 1]):
            return call.args[pos]
        return None

    def _alg_name(self, node: ast.AST) -> tuple[str | list | None, Resolution]:
        """Algorithm from an argument: literal, constant, `hashes.SHA256()`, `hashlib.sha256`, `ssl.PROTOCOL_*`."""
        target = node.func if isinstance(node, ast.Call) else node
        q = self.qualname(target)
        if q:
            last = q.split(".")[-1]
            if q.startswith("ssl.PROTOCOL_"):
                return _SSL_PROTOCOLS.get(last), Resolution.API_IMPLIED
            if q.startswith((f"{C}.hashes.", "hashlib.", "Crypto.Hash.")):
                return last.replace("_", "-"), Resolution.API_IMPLIED
            if ".MODE_" in q:
                return last.removeprefix("MODE_"), Resolution.API_IMPLIED
            return None, Resolution.UNRESOLVED
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "new":
            q2 = self.qualname(node.func.value)  # Crypto.Hash.SHA256.new()
            if q2 and q2.startswith("Crypto.Hash."):
                return q2.split(".")[-1], Resolution.API_IMPLIED
        v, r = self.resolve(node)
        if isinstance(v, (str, list)):
            return v, r
        return None, Resolution.UNRESOLVED

    # ----- calls -----
    def _call(self, call: ast.Call, consumed: set[int]) -> None:
        q = self.qualname(call.func)
        if q is None:
            if isinstance(call.func, ast.Attribute) and call.func.attr in _KEY_METHODS:
                self._fold_operation_hash(call, consumed)
            return
        rule = RULES.get(q)
        if rule is None:
            for prefix, op in PREFIX_RULES:
                if q.startswith(prefix):
                    name = q[len(prefix):]
                    if "." in name or name in _HASHLIB_NON_ALG:
                        return
                    info = classify(name.replace("_", "-"))
                    if info is None:
                        return
                    f = self._new(call, f"python.{prefix.rstrip('.').split('.')[-1]}", UsageKind.ACTIVE_USAGE,
                                  api=q, operation=op, raw_algorithm=name, resolution=Resolution.API_IMPLIED)
                    f.apply_algorithm(info)
                    if op == Operation.CIPHER:
                        self._cipher_mode(call, f)
                    self._absorb(call, f, consumed)
                    return
            if q.startswith("Crypto.Hash.") and q.endswith(".new"):
                name = q.split(".")[-2]
                info = classify(name)
                if info:
                    f = self._new(call, "python.pycryptodome.hash", UsageKind.ACTIVE_USAGE, api=q,
                                  operation=Operation.DIGEST, raw_algorithm=name, resolution=Resolution.API_IMPLIED)
                    f.apply_algorithm(info)
            return

        f = self._new(call, "python." + q.split(".")[0].lower(), UsageKind.ACTIVE_USAGE, api=q, operation=rule.op,
                      resolution=Resolution.API_IMPLIED)
        if rule.note:
            f.notes.append(rule.note)
        raws: list[str] = []
        if rule.alg_arg is not None:
            arg = self._arg(call, rule.alg_arg)
            if arg is None and rule.default_alg:
                raws = [rule.default_alg]
                f.notes.append(f"algorithm not specified; library default {rule.default_alg}")
            elif arg is not None:
                val, res = self._alg_name(arg)
                f.resolution = res
                if isinstance(val, str):
                    raws = [val]
                elif isinstance(val, list):
                    raws = [str(x) for x in val]
            if not raws:
                f.resolution = Resolution.UNRESOLVED
                f.notes.append("algorithm argument is dynamic")
        elif rule.unresolved_ok:
            f.resolution = Resolution.UNRESOLVED
            f.notes.append("key/certificate algorithm determined by data at runtime")

        if rule.alg and rule.alg_arg is not None:
            # e.g. hmac.new(..., digestmod=hashlib.sha256): fixed family, argument gives the hash
            info = classify(rule.alg) or AlgorithmInfo(rule.alg, Primitive.MAC, QuantumStatus.QUANTUM_RESISTANT)
            f.raw_algorithm = rule.alg
            f.apply_algorithm(info)
            if raws:
                h = classify(raws[0])
                f.hash = h.family if h else raws[0]
                if h:
                    f.quantum_status = h.status
            self._absorb(call, f, consumed)
            return

        if rule.alg:
            raws = [rule.alg]
        if q == "hashlib.pbkdf2_hmac" and raws:
            raws = [f"PBKDF2WithHmac{raws[0]}"]

        if not raws:
            self._absorb(call, f, consumed)
            return
        self._apply(call, f, rule, raws[0])
        for extra in raws[1:]:   # jwt.decode(algorithms=[...]) -> one finding per algorithm
            g = self._new(call, f.rule_id, UsageKind.ACTIVE_USAGE, api=q, operation=rule.op,
                          resolution=f.resolution)
            self._apply(call, g, rule, extra)
        self._absorb(call, f, consumed)

    def _apply(self, call: ast.Call, f: Finding, rule: Rule, raw: str) -> None:
        f.raw_algorithm = raw
        if raw == "DSA/ECDSA":
            info = AlgorithmInfo("DSA/ECDSA", Primitive.SIGNATURE, QuantumStatus.QUANTUM_VULNERABLE)
        elif raw == "AES-GCM":
            info = AlgorithmInfo("AES", Primitive.AE, QuantumStatus.QUANTUM_RESISTANT, mode="GCM")
        else:
            info = classify(raw, rule.primitive)
        if id(call) in self.hash_hint and f.hash is None:
            f.hash = self.hash_hint[id(call)]
        if info is None:
            f.resolution = Resolution.UNRESOLVED
            f.notes.append("algorithm string not in catalog")
            return
        f.apply_algorithm(info)
        if rule.primitive:
            f.primitive = rule.primitive.value
        if rule.padding:
            f.padding = rule.padding
        if q_ks := self._arg(call, rule.key_size):
            v, _ = self.resolve(q_ks)
            if isinstance(v, int):
                f.key_size = v
        if rule.curve_arg:
            c = self._arg(call, rule.curve_arg)
            if c is not None:
                name = None
                if isinstance(c, ast.Call):
                    q = self.qualname(c.func)
                    name = q.split(".")[-1] if q else None
                elif isinstance(c, (ast.Name, ast.Attribute)) and self.qualname(c):
                    name = self.qualname(c).split(".")[-1]
                else:
                    v, _ = self.resolve(c)
                    name = v if isinstance(v, str) else None
                if name:
                    f.curve = normalize_curve(name) or name
        if rule.mode_arg:
            m = self._arg(call, rule.mode_arg)
            if m is not None:
                mode, _ = self._alg_name(m)
                if isinstance(mode, str):
                    f.mode = mode
                    if mode.upper() == "ECB":
                        f.notes.append("ECB mode leaks plaintext patterns")
                        f.quantum_status = QuantumStatus.CLASSICALLY_WEAK

    def _fold_operation_hash(self, call: ast.Call, consumed: set[int]) -> None:
        hashes, others = [], []
        for a in call.args + [k.value for k in call.keywords]:
            q = self.qualname(a.func) if isinstance(a, ast.Call) else None
            if q and q.startswith((f"{C}.hashes.", "hashlib.")):
                hashes.append((a, q))
            elif isinstance(a, ast.Call):
                others.append(a)
        if not hashes or not others:
            return
        a, q = hashes[0]
        info = classify(q.split(".")[-1].replace("_", "-"))
        if info is None:
            return
        consumed.add(id(a))
        for o in others:
            self.hash_hint[id(o)] = info.family

    def _cipher_mode(self, call: ast.Call, f: Finding) -> None:
        parent = self.parents.get(id(call))
        if not isinstance(parent, ast.Call) or (self.qualname(parent.func) or "") != f"{C}.ciphers.Cipher":
            return
        for a in parent.args + [k.value for k in parent.keywords]:
            q = self.qualname(a.func) if isinstance(a, ast.Call) else None
            if q and q.startswith(f"{C}.ciphers.modes."):
                f.mode = q.split(".")[-1]
                if f.mode == "ECB":
                    f.notes.append("ECB mode leaks plaintext patterns")
                    f.quantum_status = QuantumStatus.CLASSICALLY_WEAK

    def _absorb(self, call: ast.Call, f: Finding, consumed: set[int]) -> None:
        """Hash objects passed as parameters (OAEP(algorithm=SHA256()), ECDSA(SHA256())) describe the parent
        operation; they are folded into the parent finding instead of being reported separately."""
        for a in list(call.args) + [k.value for k in call.keywords]:
            for sub in ast.walk(a):
                if not isinstance(sub, ast.Call):
                    continue
                q = self.qualname(sub.func)
                if q and q.startswith((f"{C}.hashes.", "hashlib.")):
                    consumed.add(id(sub))
                    if f.hash is None:
                        info = classify(q.split(".")[-1].replace("_", "-"))
                        if info and info.primitive == Primitive.HASH:
                            f.hash = info.family

    # ----- comments -----
    def _comments(self) -> None:
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(self.text).readline))
        except (tokenize.TokenError, SyntaxError, IndentationError):
            return
        for tok in tokens:
            if tok.type != tokenize.COMMENT:
                continue
            seen = set()
            for m in COMMENT_ALGORITHM_RE.finditer(tok.string):
                if m.group(1) in seen:
                    continue
                seen.add(m.group(1))
                info = classify(m.group(1).replace(" ", "")) or AlgorithmInfo(
                    m.group(1), Primitive.UNKNOWN, QuantumStatus.UNKNOWN)
                f = Finding(rule_id="python.comment.mention", path=self.f.rel_path, line=tok.start[0], column=1,
                            language="python", usage_kind=UsageKind.COMMENT, context=self.context,
                            evidence=tok.string.strip()[:240], raw_algorithm=m.group(1))
                f.apply_algorithm(info)
                self.findings.append(f)

    # ----- helpers -----
    def _new(self, node: ast.AST, rule: str, kind: UsageKind, **kw) -> Finding:
        line = getattr(node, "lineno", 1)
        ev = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        f = Finding(rule_id=rule, path=self.f.rel_path, line=line, column=getattr(node, "col_offset", 0) + 1,
                    language="python", usage_kind=kind, context=self.context, evidence=ev[:240],
                    symbol=self._symbol(node), **kw)
        self.findings.append(f)
        return f

    def _symbol(self, node: ast.AST) -> str | None:
        names = []
        p = self.parents.get(id(node))
        while p is not None:
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(p.name)
            p = self.parents.get(id(p))
        return ".".join(reversed(names)) or None
