"""Java scanner: tree-sitter AST analysis of JCA / JWT library usage.

Two passes: index() collects String/int constants repo-wide (Class.FIELD) so that
`Cipher.getInstance(CryptoConstants.RSA_TRANSFORMATION)` resolves; scan() emits findings.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

import tree_sitter_java as tsj
from tree_sitter import Language, Node, Parser

from ..algorithms import COMMENT_ALGORITHM_RE, AlgorithmInfo, Primitive, QuantumStatus, classify, normalize_curve
from ..models import CodeContext, Finding, Operation, Resolution, UsageKind
from ..repo import RepoFile

_LANG = Language(tsj.language())

# JCA engine classes whose getInstance(alg) selects an algorithm.
JCA_ENGINES: dict[str, tuple[Operation, Primitive | None]] = {
    "KeyPairGenerator": (Operation.KEYGEN, None),
    "KeyGenerator": (Operation.KEYGEN, None),
    "Cipher": (Operation.CIPHER, Primitive.PKE),
    "Signature": (Operation.SIGNATURE, Primitive.SIGNATURE),
    "KeyAgreement": (Operation.KEY_AGREEMENT, Primitive.KEY_AGREE),
    "KeyFactory": (Operation.KEY_IMPORT, None),
    "MessageDigest": (Operation.DIGEST, None),
    "Mac": (Operation.MAC, None),
    "SecretKeyFactory": (Operation.KEY_DERIVATION, None),
    "SSLContext": (Operation.TLS, None),
    "KEM": (Operation.KEY_AGREEMENT, Primitive.KEM),
}

# Follow-up calls on the engine object that refine operation / parameters.
_DIRECTION = {
    "initSign": Operation.SIGN,
    "initVerify": Operation.VERIFY,
}
_CIPHER_MODES = {"ENCRYPT_MODE": Operation.ENCRYPT, "WRAP_MODE": Operation.ENCRYPT,
                 "DECRYPT_MODE": Operation.DECRYPT, "UNWRAP_MODE": Operation.DECRYPT}

CRYPTO_IMPORT_PREFIXES = (
    "java.security", "javax.crypto", "javax.net.ssl", "org.bouncycastle", "io.jsonwebtoken",
    "com.nimbusds.jose", "com.nimbusds.jwt", "com.auth0.jwt", "com.google.crypto.tink",
    "org.springframework.security.crypto",
)

# JWT algorithm enums: jjwt (SignatureAlgorithm.RS256, Jwts.SIG.RS256), nimbus (JWSAlgorithm.RS256)
_JWT_HOLDERS = {"SignatureAlgorithm", "Jwts.SIG", "JWSAlgorithm"}
_JWT_ALG = re.compile(r"^(RS|PS|ES|HS)(256|384|512)$|^EdDSA$|^Ed25519$")
_NIMBUS_JWE = {
    "RSA_OAEP_256": ("RSA", "OAEP"), "RSA_OAEP": ("RSA", "OAEP"), "RSA1_5": ("RSA", "PKCS1v1.5"),
    "ECDH_ES": ("ECDH", None), "ECDH_ES_A128KW": ("ECDH", None), "ECDH_ES_A256KW": ("ECDH", None),
}
# auth0 java-jwt: Algorithm.RSA256(pub, priv)
_AUTH0 = re.compile(r"^(RSA|ECDSA|HMAC)(256|384|512)$")

_SPEC_CURVE = {"ECGenParameterSpec"}
_SPEC_RSA = {"RSAKeyGenParameterSpec"}

Value = str | int
# Constant expression kept from pass 1: ("lit", v) | ("ref", "Class.FIELD") | ("cat", Expr, Expr) | None
Expr = tuple | None


def _to_expr(n: Node, cls: str, depth: int = 0) -> Expr:
    """Reduce an initializer to a tiny expression; identifiers are qualified with the DEFINING class."""
    if depth > 8:
        return None
    t = n.type
    if t == "string_literal":
        return ("lit", _string_value(n))
    if t in ("decimal_integer_literal", "hex_integer_literal"):
        try:
            return ("lit", int(_text(n).rstrip("lL").replace("_", ""), 0))
        except ValueError:
            return None
    if t == "parenthesized_expression" and n.named_children:
        return _to_expr(n.named_children[0], cls, depth + 1)
    if t == "identifier":
        return ("ref", f"{cls}.{_text(n)}")
    if t == "field_access":
        return ("ref", f"{_text(n.child_by_field_name('object')).split('.')[-1]}.{_text(n.child_by_field_name('field'))}")
    if t == "binary_expression" and _text(n.child_by_field_name("operator")) == "+":
        left = _to_expr(n.child_by_field_name("left"), cls, depth + 1)
        right = _to_expr(n.child_by_field_name("right"), cls, depth + 1)
        return ("cat", left, right) if left and right else None
    return None


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _text(n: Node | None) -> str:
    return n.text.decode("utf-8", errors="replace") if n is not None and n.text is not None else ""


def _string_value(n: Node) -> str:
    t = _text(n)
    if t.startswith('"""'):
        return t[3:-3].strip()
    s = t[1:-1] if len(t) >= 2 else t
    return s.replace('\\"', '"').replace("\\\\", "\\")


def _class_name(n: Node) -> str | None:
    if n.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
        return _text(n.child_by_field_name("name"))
    return None


class JavaScanner:
    language = "java"

    def __init__(self) -> None:
        self._parser = Parser(_LANG)
        # "Class.FIELD" -> small expression tuples. Trees are NOT kept between passes: memory stays bounded
        # by one file, not by repository size.
        self.repo_constants: dict[str, list[Expr]] = {}

    # ---------- pass 1 ----------
    def index(self, f: RepoFile, text: str) -> None:
        root = self._parser.parse(text.encode("utf-8")).root_node
        for n in _walk(root):
            if n.type != "field_declaration":
                continue
            mods = next((c for c in n.children if c.type == "modifiers"), None)
            mtext = _text(mods)
            if "static" not in mtext or "final" not in mtext:
                continue
            cls = self._enclosing_class(n)
            for d in n.children_by_field_name("declarator"):
                val = d.child_by_field_name("value")
                if val is not None and cls:
                    key = f"{cls}.{_text(d.child_by_field_name('name'))}"
                    self.repo_constants.setdefault(key, []).append(_to_expr(val, cls))

    def eval_constant(self, key: str, depth: int = 0) -> Value | None:
        """Value of a repo-wide constant if every definition agrees, else None."""
        vals = set()
        for e in self.repo_constants.get(key, []) or [None]:
            v = self._eval(e, depth + 1)
            if v is None:
                return None
            vals.add(v)
        return vals.pop() if len(vals) == 1 else None

    def _eval(self, e: Expr, depth: int) -> Value | None:
        if e is None or depth > 8:
            return None
        if e[0] == "lit":
            return e[1]
        if e[0] == "ref":
            return self.eval_constant(e[1], depth)
        left, right = self._eval(e[1], depth + 1), self._eval(e[2], depth + 1)
        return f"{left}{right}" if left is not None and right is not None else None

    # ---------- pass 2 ----------
    def scan(self, f: RepoFile, text: str, context: CodeContext) -> list[Finding]:
        root = self._parser.parse(text.encode("utf-8")).root_node
        return _FileScan(self, f, root, context).run()

    def _enclosing_class(self, n: Node) -> str | None:
        p = n.parent
        while p is not None:
            c = _class_name(p)
            if c:
                return c
            p = p.parent
        return None


class _FileScan:
    def __init__(self, owner: JavaScanner, f: RepoFile, root: Node, context: CodeContext):
        self.o = owner
        self.f = f
        self.root = root
        self.context = context
        self.lines = _text(root).splitlines()
        self.decls: dict[str, list[Node]] = {}        # simple name -> initializer nodes (fields + locals)
        self.static_imports: dict[str, str] = {}      # simple name -> Class.FIELD
        self.findings: list[Finding] = []
        self.has_error = root.has_error

    def run(self) -> list[Finding]:
        for n in _walk(self.root):
            if n.type == "variable_declarator":
                v = n.child_by_field_name("value")
                if v is not None:
                    self.decls.setdefault(_text(n.child_by_field_name("name")), []).append(v)
            elif n.type == "import_declaration":
                self._import(n)
        for n in _walk(self.root):
            t = n.type
            if t == "method_invocation":
                self._invocation(n)
            elif t == "field_access":
                self._field_access(n)
            elif t in ("line_comment", "block_comment"):
                self._comment(n)
        return self.findings

    # ----- helpers -----
    def _new(self, n: Node, rule: str, kind: UsageKind, **kw) -> Finding:
        line = n.start_point[0] + 1
        ev = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else _text(n)
        f = Finding(rule_id=rule, path=self.f.rel_path, line=line, column=n.start_point[1] + 1,
                    language="java", usage_kind=kind, context=self.context, evidence=ev[:240],
                    symbol=self._symbol(n), **kw)
        if self.has_error:
            f.notes.append("file has parse errors; analysis may be partial")
        self.findings.append(f)
        return f

    def _symbol(self, n: Node) -> str | None:
        method = cls = None
        p = n.parent
        while p is not None:
            if method is None and p.type in ("method_declaration", "constructor_declaration"):
                method = _text(p.child_by_field_name("name"))
            c = _class_name(p)
            if c:
                cls = c
                break
            p = p.parent
        if cls and method:
            return f"{cls}.{method}"
        return cls or method

    def resolve(self, n: Node | None, depth: int = 0) -> tuple[Value | None, Resolution]:
        """Statically resolve an expression to a str/int constant."""
        if n is None or depth > 6:
            return None, Resolution.UNRESOLVED
        t = n.type
        if t == "string_literal":
            return _string_value(n), Resolution.LITERAL
        if t in ("decimal_integer_literal", "hex_integer_literal"):
            try:
                return int(_text(n).rstrip("lL").replace("_", ""), 0), Resolution.LITERAL
            except ValueError:
                return None, Resolution.UNRESOLVED
        if t == "parenthesized_expression":
            return self.resolve(n.named_children[0] if n.named_children else None, depth + 1)
        if t == "identifier":
            name = _text(n)
            cands = self.decls.get(name, [])
            if not cands and name in self.static_imports:
                return self._constant(self.static_imports[name], depth)
            return self._unique(cands, depth)
        if t == "field_access":
            obj, fld = n.child_by_field_name("object"), _text(n.child_by_field_name("field"))
            if _text(obj) == "this":
                return self._unique(self.decls.get(fld, []), depth)
            return self._constant(f"{_text(obj).split('.')[-1]}.{fld}", depth)
        if t == "binary_expression" and _text(n.child_by_field_name("operator")) == "+":
            lv, lr = self.resolve(n.child_by_field_name("left"), depth + 1)
            rv, rr = self.resolve(n.child_by_field_name("right"), depth + 1)
            if lv is not None and rv is not None:
                return f"{lv}{rv}", Resolution.CONSTANT
        return None, Resolution.UNRESOLVED

    def _constant(self, key: str, depth: int) -> tuple[Value | None, Resolution]:
        v = self.o.eval_constant(key, depth)
        return (v, Resolution.CONSTANT) if v is not None else (None, Resolution.UNRESOLVED)

    def _unique(self, cands: list[Node], depth: int) -> tuple[Value | None, Resolution]:
        vals = set()
        for c in cands:
            v, _ = self.resolve(c, depth + 1)
            if v is None:
                return None, Resolution.UNRESOLVED
            vals.add(v)
        if len(vals) == 1:
            return vals.pop(), Resolution.CONSTANT
        return None, Resolution.UNRESOLVED

    # ----- imports -----
    def _import(self, n: Node) -> None:
        txt = _text(n)
        is_static = " static " in f" {txt} "
        path = txt.replace("import", "", 1).replace("static", "", 1).strip().rstrip(";").strip()
        if is_static and not path.endswith("*"):
            parts = path.split(".")
            if len(parts) >= 2:
                self.static_imports[parts[-1]] = f"{parts[-2]}.{parts[-1]}"
        if path.startswith(CRYPTO_IMPORT_PREFIXES):
            self._new(n, "java.import.crypto", UsageKind.IMPORT, api=path)

    # ----- method invocations -----
    def _invocation(self, n: Node) -> None:
        name = _text(n.child_by_field_name("name"))
        obj = n.child_by_field_name("object")
        args = n.child_by_field_name("arguments")
        arg_nodes = args.named_children if args is not None else []
        obj_simple = _text(obj).split(".")[-1] if obj is not None else ""

        if name == "getInstance" and obj_simple in JCA_ENGINES and arg_nodes:
            self._jca(n, obj_simple, arg_nodes)
        elif obj_simple == "Algorithm" and _AUTH0.match(name):
            m = _AUTH0.match(name)
            raw = {"RSA": "RS", "ECDSA": "ES", "HMAC": "HS"}[m.group(1)] + m.group(2)
            f = self._new(n, "java.jwt.auth0", UsageKind.ACTIVE_USAGE, api=f"Algorithm.{name}",
                          raw_algorithm=raw, operation=Operation.JWT, resolution=Resolution.API_IMPLIED)
            f.apply_algorithm(classify(raw))

    def _jca(self, n: Node, engine: str, args: list[Node]) -> None:
        op, hint = JCA_ENGINES[engine]
        value, res = self.resolve(args[0])
        f = self._new(n, f"java.jca.{engine}", UsageKind.ACTIVE_USAGE, api=f"{engine}.getInstance",
                      operation=op, resolution=res)
        if value is None or not isinstance(value, str):
            f.notes.append(f"algorithm argument is dynamic: {_text(args[0])[:80]}")
            return
        f.raw_algorithm = value
        info = classify(value, hint)
        if info is None:
            f.resolution = Resolution.UNRESOLVED
            f.notes.append("algorithm string not in catalog")
            return
        if engine == "KeyGenerator" and info.family == "HMAC":
            op = Operation.MAC
        f.apply_algorithm(info)
        f.operation = op
        self._followups(n, engine, f)

    def _followups(self, call: Node, engine: str, f: Finding) -> None:
        var = self._assigned_var(call)
        if var is None:
            return
        scopes = [self._enclosing(call, ("method_declaration", "constructor_declaration", "lambda_expression")),
                  self._enclosing(call, ("class_body",))]
        for scope in scopes:
            if scope is None:
                continue
            found = False
            directions: set[Operation] = set()
            for m in _walk(scope):
                if m.type != "method_invocation":
                    continue
                mobj = m.child_by_field_name("object")
                if mobj is None or _text(mobj).removeprefix("this.") != var:
                    continue
                mname = _text(m.child_by_field_name("name"))
                margs = m.child_by_field_name("arguments")
                margs = margs.named_children if margs is not None else []
                if mname in ("initialize", "init") and engine in ("KeyPairGenerator", "KeyGenerator") and margs:
                    found |= self._keyparams(margs[0], f)
                elif mname == "init" and engine == "Cipher" and margs:
                    mode = _text(margs[0]).split(".")[-1]
                    if mode in _CIPHER_MODES:
                        directions.add(_CIPHER_MODES[mode])
                        found = True
                elif mname in _DIRECTION and engine == "Signature":
                    directions.add(_DIRECTION[mname])
                    found = True
            if len(directions) == 1:
                f.operation = directions.pop()
            if found:
                return

    def _keyparams(self, arg: Node, f: Finding) -> bool:
        node = arg
        if node.type == "identifier":       # local spec variable: follow its initializer
            cands = self.decls.get(_text(node), [])
            if len(cands) == 1 and cands[0].type == "object_creation_expression":
                node = cands[0]
        if node.type == "object_creation_expression":
            typ = _text(node.child_by_field_name("type")).split(".")[-1]
            a = node.child_by_field_name("arguments")
            a = a.named_children if a is not None else []
            if typ in _SPEC_CURVE and a:
                v, _ = self.resolve(a[0])
                if isinstance(v, str):
                    f.curve = normalize_curve(v) or v
                    return True
            if typ in _SPEC_RSA and a:
                v, _ = self.resolve(a[0])
                if isinstance(v, int):
                    f.key_size = v
                    return True
            return False
        if node.type == "field_access" and _text(node.child_by_field_name("object")).endswith("NamedParameterSpec"):
            param = _text(node.child_by_field_name("field")).replace("_", "-")
            info = classify(param)
            if info is None:
                return False
            if info.parameter_set:
                f.parameter_set = info.parameter_set
            elif info.family in ("X25519", "X448", "Ed25519", "Ed448"):
                f.apply_algorithm(info)
            return True
        v, _ = self.resolve(node)
        if isinstance(v, int):
            f.key_size = v
            return True
        return False

    def _assigned_var(self, call: Node) -> str | None:
        p = call.parent
        if p is None:
            return None
        if p.type == "variable_declarator":
            return _text(p.child_by_field_name("name"))
        if p.type == "assignment_expression":
            return _text(p.child_by_field_name("left")).removeprefix("this.")
        return None

    @staticmethod
    def _enclosing(n: Node, types: tuple[str, ...]) -> Node | None:
        p = n.parent
        while p is not None:
            if p.type in types:
                return p
            p = p.parent
        return None

    # ----- JWT enum constants -----
    def _field_access(self, n: Node) -> None:
        holder = _text(n.child_by_field_name("object"))
        fld = _text(n.child_by_field_name("field"))
        if n.parent is not None and n.parent.type == "field_access":
            return  # only consider the outermost access
        if holder in _JWT_HOLDERS and _JWT_ALG.match(fld):
            raw = "EdDSA" if fld.startswith("Ed") else fld
            f = self._new(n, "java.jwt.alg", UsageKind.ACTIVE_USAGE, api=f"{holder}.{fld}", raw_algorithm=raw,
                          operation=Operation.JWT, resolution=Resolution.API_IMPLIED)
            f.apply_algorithm(classify(raw))
        elif holder == "JWEAlgorithm" and fld in _NIMBUS_JWE:
            fam, pad = _NIMBUS_JWE[fld]
            f = self._new(n, "java.jwe.alg", UsageKind.ACTIVE_USAGE, api=f"{holder}.{fld}", raw_algorithm=fld,
                          operation=Operation.ENCRYPT, resolution=Resolution.API_IMPLIED, padding=pad)
            f.apply_algorithm(classify(fam, Primitive.PKE))

    # ----- comments -----
    def _comment(self, n: Node) -> None:
        text = _text(n)
        base = n.start_point[0]
        seen: set[tuple[int, str]] = set()
        for i, line in enumerate(text.splitlines()):
            for m in COMMENT_ALGORITHM_RE.finditer(line):
                key = (base + i + 1, m.group(1))
                if key in seen:
                    continue
                seen.add(key)
                info = classify(m.group(1).replace(" ", "")) or AlgorithmInfo(
                    m.group(1), Primitive.UNKNOWN, QuantumStatus.UNKNOWN)
                f = Finding(rule_id="java.comment.mention", path=self.f.rel_path, line=key[0], column=1,
                            language="java", usage_kind=UsageKind.COMMENT, context=self.context,
                            evidence=line.strip()[:240], raw_algorithm=m.group(1), symbol=self._symbol(n))
                f.apply_algorithm(info)
                self.findings.append(f)
