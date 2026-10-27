"""Küçük AST aday üreticisi. Adaylar açık ispatı veya otomatik bulgu değildir."""

import ast
import re

from source_context import dotted_name, inspect_source

SECRET = re.compile(r"password|passwd|secret|api_?key|access_?token|private_?key|service_?key", re.I)


def find_candidates(source, filename=""):
    tree, structure = inspect_source(source)
    nodes = list(ast.walk(tree))
    functions = [n for n in nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    scopes = structure["functions"]
    lines = source.splitlines()
    aliases = {i["alias"]: i["module"] for i in structure["imports"]}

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
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for item in targets:
                if isinstance(item, ast.Name):
                    writes.setdefault((scope_name(node), item.id), []).append((node.lineno, node.value))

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

    found = {}

    def add(node, category, facts):
        scope = owner(node)
        facts["guard_calls"] = [dotted_name(n.func) for n in nodes if isinstance(n, ast.Call)
                                and scope_name(n) == scope_name(node)
                                and dotted_name(n.func).split(".")[-1] in {"resolve", "is_relative_to", "relative_to", "commonpath", "abort", "check_permission", "has_permission"}]
        first, last = node.lineno, node.end_lineno
        key = (first, node.col_offset, category)
        found[key] = {"filename": filename, "line": first, "end_line": last,
                      "function": scope["name"] if scope else "<module>",
                      "function_start": scope["line"] if scope else first,
                      "function_end": scope["end_line"] if scope else last,
                      "code": "\n".join(lines[first - 1:last]), "category": category, "facts": facts,
                      "note": "Sezgisel AST adayı; veri akışı veya açık ispatı değildir."}

    for node in nodes:
        if isinstance(node, ast.Call):
            name = target(node.func)
            scope = scope_name(node)
            method = name.rsplit(".", 1)[-1]
            if method in {"execute", "executemany"} and node.args:
                query = resolve(node.args[0], scope)
                add(node, "sql_injection", {"query_is_dynamic": not static(node.args[0], scope),
                    "query_expression": ast.unparse(query)[:600], "separate_parameters": len(node.args) > 1 or any(k.arg in {"params", "parameters"} for k in node.keywords)})
                found[(node.lineno, node.col_offset, "sql_injection")]["related_lines"] = [getattr(query, "lineno", node.lineno)]
            if name in {"os.system", "os.popen"} or (name.startswith("subprocess.") and method in {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}):
                shell = next((k.value.value for k in node.keywords if k.arg == "shell" and isinstance(k.value, ast.Constant)), None)
                command = resolve(node.args[0], scope) if node.args else None
                add(node, "command_injection", {"callee": name, "shell": shell if shell is not None else name in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"},
                    "command_is_dynamic": bool(node.args) and not static(node.args[0], scope),
                    "argument_list": isinstance(command, (ast.List, ast.Tuple))})
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                add(node, "code_injection", {"callee": name, "argument_is_dynamic": bool(node.args) and not static(node.args[0], scope)})
            if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.load", "marshal.loads", "joblib.load", "yaml.load", "yaml.full_load", "yaml.unsafe_load"}:
                add(node, "unsafe_deserialization", {"callee": name,
                    "loader": next((ast.unparse(k.value) for k in node.keywords if k.arg == "Loader"), "unspecified")})
            if (name in {"open", "io.open"} and node.args and not static(node.args[0], scope)) or (
                    method in {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink"}
                    and isinstance(node.func, ast.Attribute) and not static(node.func.value, scope)):
                add(node, "path_traversal", {"callee": name, "dynamic_path": True, "containment_checks_must_be_reviewed": True})
            for keyword in node.keywords:
                if keyword.arg and SECRET.search(keyword.arg) and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, (str, bytes)) and len(keyword.value.value) > 3:
                    add(node, "hardcoded_secret", {"credential_argument": keyword.arg, "literal_value": True})
            if name.startswith("random.") and method in {"random", "randint", "randrange", "choice", "choices", "getrandbits"}:
                add(node, "weak_randomness", {"callee": name, "security_usage_must_be_established": True})
            if name == "tempfile.mktemp":
                add(node, "unsafe_file", {"callee": name, "atomic_creation": False})
            if any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
                add(node, "tls_verification", {"callee": name, "verify_false": True, "network_client_must_be_established": True})
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(SECRET.search(dotted_name(t)) and not re.search(r"field|label|name", dotted_name(t), re.I) for t in targets):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)) and len(node.value.value) > 3:
                    add(node, "hardcoded_secret", {"literal_assignment": True})
        if isinstance(node, ast.Return) and node.value is not None and isinstance(node.value, ast.Constant):
            if SECRET.search(scope_name(node)) and isinstance(node.value.value, (str, bytes)) and len(node.value.value) > 3:
                add(node, "hardcoded_secret", {"credential_named_function": True, "literal_return": True})
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            routes = [d for d in node.decorator_list if isinstance(d, ast.Call)
                      and dotted_name(d.func).split(".")[-1] in {"route", "post", "put", "delete", "patch"}]
            if routes:
                add(node, "access_control", {"web_handler_candidate": True,
                    "decorators": [ast.unparse(d)[:160] for d in node.decorator_list],
                    "authorization_must_be_reviewed": True})
    return [{**candidate, "candidate_id": f"c{index}"} for index, (_, candidate) in enumerate(sorted(found.items()), 1)]
