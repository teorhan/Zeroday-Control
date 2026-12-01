"""Küçük AST aday üreticisi. Adaylar açık ispatı veya otomatik bulgu değildir."""

import ast
import re

from ollama_client import AnalysisError
from source_context import dotted_name, inspect_source

SECRET = re.compile(r"password|passwd|pwd|secret|api_?key|auth_?key|access_?token|auth_?token|bearer_?token"
                    r"|refresh_?token|private_?key|service_?key", re.I)
SECRET_EXCLUDE = re.compile(r"field|label|name", re.I)
GUARD_METHODS = {"resolve", "is_relative_to", "relative_to", "commonpath", "abort", "check_permission",
                 "has_permission"}
SUBPROCESS_METHODS = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
HTTP_CLIENTS = {"requests", "httpx"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
# Uygulamanın kendisinin ürettiği yollar dış girdi değildir (path traversal adayı olmaz; mktemp ayrıca CWE-377).
APP_GENERATED_PATHS = {"tempfile.mktemp", "tempfile.mkdtemp", "tempfile.gettempdir", "uuid.uuid4", "uuid.uuid1"}
SECURITY_CONTEXT = re.compile(r"token|passw|pwd|secret|reset|otp|2fa|mfa|session|salt|nonce|key|auth|csrf|verif|captcha|credential", re.I)
XML_PARSERS = {"lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.iterparse",
               "xml.dom.minidom.parse", "xml.dom.minidom.parseString", "xml.dom.pulldom.parse",
               "xml.dom.pulldom.parseString", "xml.sax.parse", "xml.sax.parseString"}


def is_secret_name(name):
    return bool(SECRET.search(name)) and not SECRET_EXCLUDE.search(name)


def literal_text(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and len(node.value) > 3


def find_candidates(source, filename=""):
    try:
        return _find_candidates(source, filename)
    except RecursionError as exc:
        raise AnalysisError("AST aday çıkarımı için ifade yapısı fazla derin. İç içe ifadeleri sadeleştirin.") from exc


def _find_candidates(source, filename):
    tree, structure = inspect_source(source)
    nodes = list(ast.walk(tree))
    functions = [n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    scopes = structure["functions"]
    lines = source.splitlines()
    aliases = {i["alias"]: i["module"] for i in structure["imports"]}
    imported = {i["module"].split(".")[0] for i in structure["imports"]}

    def owner(node):
        enclosing = [f for f in scopes if f["line"] <= node.lineno <= f["end_line"]]
        return min(enclosing, key=lambda f: f["end_line"] - f["line"]) if enclosing else None

    def scope_name(node):
        scope = owner(node)
        return scope["name"] if scope else "<module>"

    def target(node):
        name = dotted_name(node)
        first, _, rest = name.partition(".")
        return aliases.get(first, first) + ("." + rest if rest else "")

    writes = {}
    # Koruma çağrıları ve karşılaştırmalar kapsam başına bir kez hesaplanır (aday başına tüm ağacı gezmek O(n²) idi).
    guards = {}
    checked = {}
    callers = {}
    local_names = {f.name for f in functions}
    for node in nodes:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in local_names:
            callers.setdefault(node.func.id, set()).add(scope_name(node))
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for item in targets:
                if isinstance(item, ast.Name):
                    writes.setdefault((scope_name(node), item.id), []).append((node.lineno, node.value))
        elif isinstance(node, ast.Call) and dotted_name(node.func).split(".")[-1] in GUARD_METHODS:
            guards.setdefault(scope_name(node), []).append(dotted_name(node.func))
        elif isinstance(node, ast.Compare):
            names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            checked.setdefault(scope_name(node), set()).update(names)

    def resolve(node, scope, depth=0, bindings=None):
        if depth > 5:
            return node
        bindings = bindings or {}
        if isinstance(node, ast.Name):
            if node.id in bindings:
                return bindings[node.id]
            eligible = [v for line, v in writes.get((scope, node.id), []) if line <= node.lineno]
            if not eligible:
                if any(f["name"] == scope and node.id in f["parameters"] for f in scopes):
                    return node
                eligible = [v for _, v in writes.get(("<module>", node.id), [])]
            if len(eligible) == 1:
                return resolve(eligible[0], scope, depth + 1, bindings)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            definitions = [f for f in functions if f.name == node.func.id]
            if len(definitions) == 1:
                fn = definitions[0]
                returns = [r.value for r in ast.walk(fn) if isinstance(r, ast.Return) and r.value is not None
                           and scope_name(r) == scope_name(fn)]
                if len(returns) == 1:
                    params = fn.args.posonlyargs + fn.args.args
                    bound = {p.arg: resolve(a, scope, depth + 1, bindings) for p, a in zip(params, node.args)}
                    expanded = resolve(returns[0], scope_name(fn), depth + 1, bound)
                    if not isinstance(expanded, (ast.Name, ast.Constant)):
                        expanded._candidate_scope = scope_name(fn)
                    return expanded
        return node

    def static(node, scope, depth=0):
        if depth > 6:
            return False
        scope = getattr(node, "_candidate_scope", scope)
        value = resolve(node, scope)
        scope = getattr(value, "_candidate_scope", scope)
        if isinstance(value, ast.Constant):
            return True
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            return all(static(e, scope, depth + 1) for e in value.elts)
        if isinstance(value, ast.BinOp):
            return static(value.left, scope, depth + 1) and static(value.right, scope, depth + 1)
        if isinstance(value, ast.JoinedStr):
            return all(isinstance(e, ast.Constant) or static(e.value, scope, depth + 1) for e in value.values)
        if isinstance(value, ast.Call) and target(value.func) in {"pathlib.Path", "Path", "str"}:
            return all(static(a, scope, depth + 1) for a in value.args)
        return False

    def keyword(node, name):
        return next((k.value for k in node.keywords if k.arg == name), None)

    def constant_keyword(node, name, default=None):
        value = keyword(node, name)
        return value.value if isinstance(value, ast.Constant) else default

    def app_generated(node, scope):
        value = resolve(node, scope)
        return isinstance(value, ast.Call) and target(value.func) in APP_GENERATED_PATHS

    def security_context(node):
        """Fonksiyon, doğrudan çağıranları veya atanan değişken adı güvenlik amacına işaret ediyor mu?"""
        scope = scope_name(node)
        names = {scope} | callers.get(scope.split(".")[-1], set())
        names |= {dotted_name(t) for n in nodes if isinstance(n, ast.Assign) and n.lineno == node.lineno for t in n.targets}
        return any(SECURITY_CONTEXT.search(name) for name in names)

    def input_is_checked(expression, scope):
        """Aynı kapsamdaki bir karşılaştırma/izin listesi kontrolü ifadedeki isimlere değiyor mu?"""
        names = {n.id for n in ast.walk(expression) if isinstance(n, ast.Name)}
        return bool(names & checked.get(scope, set()))

    found = {}

    def add(node, category, facts):
        scope = owner(node)
        facts["guard_calls"] = list(guards.get(scope["name"] if scope else "<module>", []))
        first, last = node.lineno, node.end_lineno
        key = (first, node.col_offset, category)
        found[key] = {"filename": filename, "line": first, "end_line": last,
                      "function": scope["name"] if scope else "<module>",
                      "function_start": scope["line"] if scope else first,
                      "function_end": scope["end_line"] if scope else last,
                      "code": "\n".join(lines[first - 1:last]), "category": category, "facts": facts,
                      "note": "Sezgisel AST adayı; veri akışı veya açık ispatı değildir."}
        return found[key]

    for node in nodes:
        if isinstance(node, ast.Call):
            name = target(node.func)
            scope = scope_name(node)
            method = name.rsplit(".", 1)[-1]
            root = name.split(".")[0]
            if method in {"execute", "executemany"} and node.args:
                query = resolve(node.args[0], scope)
                add(node, "sql_injection", {"query_is_dynamic": not static(node.args[0], scope),
                    "query_expression": ast.unparse(query)[:600], "separate_parameters": len(node.args) > 1 or any(k.arg in {"params", "parameters"} for k in node.keywords)})
                found[(node.lineno, node.col_offset, "sql_injection")]["related_lines"] = [getattr(query, "lineno", node.lineno)]
            if name in {"os.system", "os.popen"} or (name.startswith("subprocess.") and method in SUBPROCESS_METHODS):
                shell = constant_keyword(node, "shell")
                command = resolve(node.args[0], scope) if node.args else None
                add(node, "command_injection", {"callee": name, "shell": shell if shell is not None else name in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"},
                    "command_is_dynamic": bool(node.args) and not static(node.args[0], scope),
                    "argument_list": isinstance(command, (ast.List, ast.Tuple))})
            elif name == "asyncio.create_subprocess_shell" or name in {"pty.spawn", "commands.getoutput"}:
                add(node, "command_injection", {"callee": name, "shell": name != "pty.spawn",
                    "command_is_dynamic": bool(node.args) and not static(node.args[0], scope), "argument_list": False})
            elif re.fullmatch(r"os\.(exec|spawn)[lv]p?e?", name) and node.args:
                # Kabuk yok; ancak çalıştırılacak programın yolu dinamikse dış veri programı seçebilir.
                add(node, "command_injection", {"callee": name, "shell": False,
                    "command_is_dynamic": not all(static(a, scope) for a in node.args),
                    "argument_list": static(node.args[0], scope)})
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                add(node, "code_injection", {"callee": name, "argument_is_dynamic": bool(node.args) and not static(node.args[0], scope)})
            elif name in {"compile", "builtins.compile", "__import__", "importlib.import_module"} and node.args and not static(node.args[0], scope):
                add(node, "code_injection", {"callee": name, "argument_is_dynamic": True})
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads",
                        "joblib.load", "yaml.load", "yaml.full_load", "yaml.unsafe_load", "shelve.open",
                        "jsonpickle.decode", "pandas.read_pickle"}:
                add(node, "unsafe_deserialization", {"callee": name,
                    "loader": next((ast.unparse(k.value) for k in node.keywords if k.arg == "Loader"), "unspecified")})
            module_call = isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id in aliases
            if (name in {"open", "io.open"} and node.args and not static(node.args[0], scope)
                    and not app_generated(node.args[0], scope)) or (
                    method in {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink"}
                    and isinstance(node.func, ast.Attribute) and (
                        not static(node.args[0], scope) if module_call and node.args else
                        not module_call and not static(node.func.value, scope))):
                add(node, "path_traversal", {"callee": name, "dynamic_path": True, "containment_checks_must_be_reviewed": True})
            if method in {"extractall", "unpack_archive"} and ({"tarfile", "zipfile", "shutil"} & imported):
                extraction_filter = constant_keyword(node, "filter")
                add(node, "archive_extraction", {"callee": name, "extraction_filter": extraction_filter,
                    "members_selected": keyword(node, "members") is not None,
                    "safe_configuration": extraction_filter in {"data", "tar"}})
            for item in node.keywords:
                if item.arg and is_secret_name(item.arg) and literal_text(item.value):
                    add(node, "hardcoded_secret", {"credential_argument": item.arg, "literal_value": True})
            if name.startswith("random.") and method in {"random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "shuffle"}:
                add(node, "weak_randomness", {"callee": name, "security_usage_must_be_established": True,
                                              "security_context": security_context(node)})
            if name == "tempfile.mktemp":
                add(node, "unsafe_file", {"callee": name, "atomic_creation": False})
            is_jwt = name in {"jwt.decode", "jose.jwt.decode"}
            if not is_jwt and constant_keyword(node, "verify") is False:
                add(node, "tls_verification", {"callee": name, "verify_false": True, "network_client_must_be_established": True})
            if is_jwt:
                options = keyword(node, "options")
                disabled = isinstance(options, ast.Dict) and any(
                    isinstance(k, ast.Constant) and k.value in {"verify_signature", "verify_exp", "verify_aud"}
                    and isinstance(v, ast.Constant) and v.value is False for k, v in zip(options.keys, options.values))
                algorithms = keyword(node, "algorithms")
                allows_none = algorithms is not None and "none" in ast.unparse(algorithms).casefold()
                if disabled or allows_none or constant_keyword(node, "verify") is False or algorithms is None:
                    add(node, "jwt_verification", {"callee": name, "verification_disabled": disabled or constant_keyword(node, "verify") is False,
                        "algorithms_pinned": algorithms is not None and not allows_none})
            url_index = 1 if method == "request" else 0
            if root in HTTP_CLIENTS and method in HTTP_METHODS or name in {"urllib.request.urlopen", "urllib.request.Request"}:
                url = node.args[url_index] if len(node.args) > url_index else keyword(node, "url")
                if url is not None and not static(url, scope):
                    add(node, "ssrf", {"callee": name, "url_is_dynamic": True,
                        "url_expression": ast.unparse(resolve(url, scope))[:300],
                        "input_checked": input_is_checked(url, scope)})
            if name in {"hashlib.md5", "hashlib.sha1"} or (name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant)
                                                           and str(node.args[0].value).casefold() in {"md5", "sha1"}):
                not_security = constant_keyword(node, "usedforsecurity") is False
                add(node, "weak_hash", {"callee": name, "usedforsecurity_false": not_security,
                    "security_usage_must_be_established": True, "safe_configuration": not_security})
            if name in {"flask.render_template_string", "jinja2.Template", "jinja2.Environment.from_string"} or (
                    method == "from_string" and "jinja2" in imported):
                template = node.args[0] if node.args else keyword(node, "source")
                if template is not None and not static(template, scope):
                    add(node, "ssti", {"callee": name, "template_is_dynamic": True})
            if method == "run" and constant_keyword(node, "debug") is True:
                add(node, "debug_mode", {"callee": name, "debug_true": True})
            if name in XML_PARSERS or name == "lxml.etree.XMLParser":
                resolve_entities = constant_keyword(node, "resolve_entities")
                if name != "lxml.etree.XMLParser" or resolve_entities is True or constant_keyword(node, "no_network") is False:
                    add(node, "xxe", {"callee": name, "resolve_entities": resolve_entities,
                        "parser_argument": keyword(node, "parser") is not None or len(node.args) > 1,
                        "safe_configuration": resolve_entities is False})
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(is_secret_name(dotted_name(t)) for t in targets) and literal_text(node.value):
                add(node, "hardcoded_secret", {"literal_assignment": True})
            if (scope_name(node) == "<module>" and isinstance(node.value, ast.Constant) and node.value.value is True
                    and any(dotted_name(t).split(".")[-1] == "DEBUG" for t in targets)):
                add(node, "debug_mode", {"debug_setting": True})
        if isinstance(node, ast.Return) and node.value is not None and isinstance(node.value, ast.Constant):
            if SECRET.search(scope_name(node)) and literal_text(node.value):
                add(node, "hardcoded_secret", {"credential_named_function": True, "literal_return": True})
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            routes = [d for d in node.decorator_list if isinstance(d, ast.Call)
                      and dotted_name(d.func).split(".")[-1] in {"route", "post", "put", "delete", "patch"}]
            if routes:
                add(node, "access_control", {"web_handler_candidate": True,
                    "decorators": [ast.unparse(d)[:160] for d in node.decorator_list],
                    "authorization_must_be_reviewed": True})
    return [{**candidate, "candidate_id": f"c{index}"} for index, (_, candidate) in enumerate(sorted(found.items()), 1)]


def secret_literals(source):
    """Raporlarda maskelenecek sabit gizli değerler (OWASP LLM02 / CWE-532). Değerler rapora yazılmaz."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    values = set()
    for node in ast.walk(tree):
        pairs = []
        if isinstance(node, ast.Call):
            pairs = [(k.arg or "", k.value) for k in node.keywords]
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            pairs = [(dotted_name(t), node.value) for t in targets]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and SECRET.search(node.name):
            pairs = [(node.name, r.value) for r in ast.walk(node) if isinstance(r, ast.Return) and r.value is not None]
        elif isinstance(node, ast.Dict):
            pairs = [(k.value, v) for k, v in zip(node.keys, node.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        for name, value in pairs:
            if is_secret_name(name) and literal_text(value):
                text = value.value.decode("utf-8", "replace") if isinstance(value.value, bytes) else value.value
                values.add(text)
    return values


def mask_value(value):
    return value[:2] + "***" if len(value) > 4 else "***"


def mask_secrets(data, secrets):
    """İç içe rapor yapısındaki tüm metinlerde sabit gizli değerleri maskeler."""
    ordered = sorted(secrets, key=len, reverse=True)

    def walk(item):
        if isinstance(item, str):
            for secret in ordered:
                if secret in item:
                    item = item.replace(secret, mask_value(secret))
            return item
        if isinstance(item, list):
            return [walk(x) for x in item]
        if isinstance(item, tuple):
            return tuple(walk(x) for x in item)
        if isinstance(item, dict):
            return {k: walk(v) for k, v in item.items()}
        return item

    return walk(data) if ordered else data
