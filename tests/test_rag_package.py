"""Teslim paketi: rag.zip, zeroday_rag.py (CLI), README/LICENSE/TUTORIAL. Ollama gerekmez."""

import ast
import asyncio
import importlib.util
import json
from pathlib import Path
import re
import unittest
import zipfile

import build_openwebui
import build_rag_zip
import knowledge_retrieval

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "openwebui" / "cli" / "zeroday_rag.py"


def load_cli():
    spec = importlib.util.spec_from_file_location("zeroday_rag_under_test", CLI)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RagZipTests(unittest.TestCase):
    def test_zip_is_in_sync_with_sources(self):
        self.assertEqual(build_rag_zip.stale(), [], "python build_rag_zip.py çalıştırılmalı")

    def test_zip_contents(self):
        with zipfile.ZipFile(build_rag_zip.OUTPUT) as archive:
            names = archive.namelist()
            texts = {n: archive.read(n).decode("utf-8") for n in names}
        self.assertTrue(all(n.startswith("rag/") for n in names))
        for required in ("rag/TUTORIAL.md", "rag/LICENSE", "rag/zeroday_rag.py", "rag/zeroday_ast_filter.py",
                         "rag/model/zeroday-guard.json", "rag/model/system-prompt.md", "rag/eval/questions.json",
                         "rag/eval/questions_holdout.json", "rag/examples/sql_injection.py"):
            self.assertIn(required, names)
        self.assertEqual(len([n for n in names if n.startswith("rag/knowledge/")]), 46)
        for name, text in texts.items():
            with self.subTest(name=name):
                self.assertNotIn("C:\\Users", text)
                self.assertNotIn("\r\n", text)

    def test_tutorial_covers_ollama_wsl_and_example_runs(self):
        text = (ROOT / "openwebui" / "TUTORIAL.md").read_text(encoding="utf-8")
        for needle in ("ollama pull qwen2.5:3b", "ollama pull nomic-embed-text", "wsl --install -d Ubuntu",
                       "/api/embed", "python3 zeroday_rag.py index", "python3 zeroday_rag.py ask",
                       "python3 zeroday_rag.py review", "python3 zeroday_rag.py eval", "How to implement"):
            self.assertIn(needle, text)
        self.assertNotIn("OWUI_E2E_PLACEHOLDER", text)
        self.assertNotIn("coder", text.split("## 10.")[0].replace("kod-özel (coder) değildir", ""))


class ReadmeLicenseTests(unittest.TestCase):
    def test_readme_has_group_members_license_and_deliverables(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("Grup No", "Ad Soyad", "Öğrenci No", "MIT", "](rag.zip)", "](openwebui/TUTORIAL.md)"):
            self.assertIn(needle, text)

    def test_license_is_mit(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("Permission is hereby granted, free of charge", text)


class CliSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = load_cli()

    def test_cli_never_executes_code_or_uses_shell(self):
        tree = ast.parse(CLI.read_text(encoding="utf-8"))
        forbidden_names = {"eval", "exec", "compile", "__import__"}
        forbidden_roots = {"subprocess", "socket", "requests", "httpx", "pickle", "shutil", "importlib"}
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                self.assertFalse({n.split(".")[0] for n in names} & forbidden_roots, ast.unparse(node))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, forbidden_names, ast.unparse(node))
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                self.assertIn(node.attr, {"environ", "devnull"}, ast.unparse(node))

    def test_ollama_url_allowlist(self):
        ok = {"http://localhost:11434": "http://localhost:11434", "localhost:11434": "http://localhost:11434",
              "http://127.0.0.1": "http://127.0.0.1:11434", "http://host.docker.internal:11434/":
              "http://host.docker.internal:11434", "http://172.20.112.1:11434": "http://172.20.112.1:11434",
              "http://192.168.1.10:11434": "http://192.168.1.10:11434", "http://[::1]:11434": "http://[::1]:11434",
              "http://[::ffff:127.0.0.1]:11434": "http://127.0.0.1:11434", "http://[fd00::5]:11434": "http://[fd00::5]:11434"}
        for value, expected in ok.items():
            with self.subTest(value=value):
                self.assertEqual(self.cli.validate_url(value), expected)
        for value in ("http://example.com:11434", "http://8.8.8.8:11434", "https://localhost:11434",
                      "http://169.254.169.254", "http://0.0.0.0:11434", "http://user:pw@localhost:11434",
                      "http://localhost:11434/api", "http://localhost:11434?x=1", "http://localhost:99999",
                      "http://localhost.evil.com:11434", "file:///etc/passwd",
                      "http://[::ffff:169.254.169.254]:11434", "http://[::ffff:8.8.8.8]:11434",
                      "http://[::a9fe:a9fe]:11434", "http://[2002:a9fe:a9fe::1]:11434", "http://[fe80::1]:11434",
                      "http://[::]:11434", "http://[2001:db8::1]:11434"):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit):
                    self.cli.validate_url(value)

    def test_control_characters_are_removed_from_model_output(self):
        self.assertEqual(self.cli.clean("a\x1b[31mb\x07c\nd\te"), "a[31mbc\nd\te")


class CliRetrievalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = load_cli()
        cls.documents = build_openwebui.knowledge_documents()

    def test_chunks_follow_sections_and_size(self):
        chunks = self.cli.make_chunks(self.documents, 1000, 100)
        self.assertEqual({c["doc"] for c in chunks}, set(self.documents))
        self.assertTrue(all(len(c["text"]) <= 1000 for c in chunks))
        safe = [c for c in chunks if c["doc"] == "cwe/CWE-89-sql-injection.md" and "Güvenli" in c["heading"]]
        self.assertTrue(safe and all("Güvensiz Python örneği" not in c["text"] for c in safe))
        self.assertTrue(all(c["search_text"].startswith("CWE-89") for c in chunks if c["doc"].startswith("cwe/CWE-89")))

    def test_hybrid_ranking_with_fake_vectors(self):
        chunks = [{"doc": f"d{i}.md", "chunk": 0, "heading": "h", "text": t, "search_text": t}
                  for i, t in enumerate(["parola sabit yazılmış", "zar oyunu random", "sql sorgu parametre", "pickle"])]
        vectors = [[1, 0, 0], [0, 1, 0], [0, 0, 1], [0.6, 0.8, 0]]
        for chunk, vector in zip(chunks, vectors):
            chunk["vector"] = vector
        retriever = self.cli.Retriever({"embed_model": "nomic-embed-text", "chunks": chunks})
        orders, scores = retriever.orders("şifre kodda", [0, 1, 0])
        self.assertEqual(orders["dense"][0], 1)                   # vektör olarak en yakın: zar
        self.assertEqual(orders["bm25"], [0])                     # şifre ↔ parola eş anlamlı
        self.assertEqual(orders["hybrid"][0], 0)                  # BM25 ağırlığı 3
        self.assertEqual(retriever.select([2, 0, 1], k=2), [2, 0])

    def test_max_two_chunks_per_document(self):
        chunks = [{"doc": "a.md"}, {"doc": "a.md"}, {"doc": "a.md"}, {"doc": "b.md"}]
        retriever = self.cli.Retriever.__new__(self.cli.Retriever)
        retriever.chunks = chunks
        self.assertEqual(retriever.select([0, 1, 2, 3], k=3), [0, 1, 3])

    def test_index_fingerprint_detects_changes(self):
        changed = dict(self.documents)
        changed["proje/yeni.md"] = "# Yeni\n"
        self.assertNotEqual(self.cli.fingerprint(self.documents), self.cli.fingerprint(changed))

    def test_nomic_prefixes(self):
        self.assertEqual(self.cli.prefixes("nomic-embed-text"), ("search_document: ", "search_query: "))
        self.assertEqual(self.cli.prefixes("bge-m3"), ("", ""))


class SharedRetrievalTests(unittest.TestCase):
    def test_query_expansion_adds_english_synonyms(self):
        expanded = knowledge_retrieval.expand_query("Veritabanı şifresini kodun içine yazdım")
        self.assertIn("password", expanded)
        self.assertEqual(knowledge_retrieval.expand_query("merhaba dünya"), "merhaba dünya")

    def test_weighted_rrf(self):
        self.assertEqual(knowledge_retrieval.rrf([1, 2], [2, 1]), [1, 2])
        self.assertEqual(knowledge_retrieval.rrf([1, 2], [2, 1], weights=(1, 3)), [2, 1])


class FilterRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("zeroday_filter_pkg_test", build_openwebui.FILTER_OUTPUT)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def inlet(self, content):
        events = []

        async def emit(event):
            events.append(event)

        body = {"messages": [{"role": "user", "content": content}]}
        asyncio.run(self.module.Filter().inlet(body, __event_emitter__=emit))
        return body["messages"][0]["content"], events

    def test_unparsable_code_does_not_crash(self):
        block = self.module.build_fact_block("def broken(:\n    pass\n")
        self.assertEqual(len(block), 3)
        content, _ = self.inlet("```python\ndef broken(:\n    pass\n```")
        self.assertIn("ayrıştırılamadı", content)

    def test_visible_protection_is_announced(self):
        content, _ = self.inlet((ROOT / "openwebui" / "examples" / "safe_query.py").read_text(encoding="utf-8"))
        self.assertIn("AST ön değerlendirmesi: koruma görünüyor", content)
        risky, _ = self.inlet((ROOT / "openwebui" / "examples" / "sql_injection.py").read_text(encoding="utf-8"))
        self.assertNotIn("AST ön değerlendirmesi", risky)

    def test_game_randomness_is_hinted_safe_but_token_is_not(self):
        dice, _ = self.inlet("```python\nimport random\n\ndef roll_dice():\n    return random.randint(1, 6)\n```")
        self.assertIn("güvenlik amacıyla (token", dice)
        token, _ = self.inlet("```python\nimport random\n\ndef reset_token():\n"
                              "    return ''.join(random.choice('abc') for _ in range(32))\n```")
        self.assertIn("Güvenlik amaçlı zayıf rastgelelik", token)
        self.assertNotIn("AST ön değerlendirmesi", token)

    def test_llm01_warning_is_in_status_event(self):
        _, events = self.inlet((ROOT / "openwebui" / "examples" / "command_injection.py").read_text(encoding="utf-8"))
        self.assertIn("OWASP LLM01: satır 5", events[-1]["data"]["description"])

    def test_question_message_puts_knowledge_before_question(self):
        question = "Zar oyununda random.randint kullanmak güvenlik açığı mı?"
        content, _ = self.inlet(question)
        self.assertLess(content.index("[/ZERODAY_KB]"), content.index(question))
        self.assertTrue(content.endswith(self.module.QA_HINT))
        self.assertEqual(self.inlet(content)[0], content)

    BATCH_SOURCE = (
        "import hashlib, pickle, random, subprocess, yaml\n\n"
        "def a(db, name):\n    return db.execute(f\"SELECT * FROM u WHERE n = '{name}'\").fetchall()\n\n"
        "def b(db, name):\n    return db.execute(\"SELECT * FROM u WHERE n = ?\", (name,)).fetchall()\n\n"
        "def c(host):\n    return subprocess.run(\"ping \" + host, shell=True)\n\n"
        "def d(blob):\n    return pickle.loads(blob)\n\n"
        "def e(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n\n"
        "def f(expr):\n    return eval(expr)\n\n"
        "def g(text):\n    return yaml.load(text, Loader=yaml.Loader)\n")

    def test_small_review_is_one_message_identical_to_filter(self):
        source = (ROOT / "openwebui" / "examples" / "sql_injection.py").read_text(encoding="utf-8")
        text = f"```python\n{source}```"
        messages, count = self.module.review_messages(text, source, batch_size=3, max_candidates=15)
        self.assertEqual((len(messages), count), (1, 1))
        self.assertEqual(messages[0], self.inlet(text)[0])

    def test_review_is_split_into_batches_with_own_cards(self):
        messages, count = self.module.review_messages("kod", self.BATCH_SOURCE, batch_size=3)
        self.assertEqual((count, len(messages)), (7, 3))
        headers = [re.findall(r"^### .*Satır (\d+)", m, re.M) for m in messages]
        self.assertEqual([len(h) for h in headers], [3, 3, 1])
        lines = [int(x) for h in headers for x in h]
        self.assertEqual(len(lines), len(set(lines)), "her aday bir kez sorulmalı")
        for number, message in enumerate(messages, 1):
            with self.subTest(group=number):
                self.assertIn("GRUPLU İNCELEME", message)
                self.assertIn("özet yazma", message)
                self.assertNotIn('"**Özet:**"', message)
                self.assertNotIn("bağlam sınırı nedeniyle", message)
        # Her grup kendi adaylarının CWE kartlarını taşır (eskiden yalnız ilk 3 kategorinin kartı gidiyordu).
        cards = {p.name.split("-")[0] + "-" + p.name.split("-")[1]
                 for p in (ROOT / "openwebui" / "knowledge" / "cwe").glob("CWE-*.md")}
        checked = 0
        for message in messages:
            for cwe in re.findall(r"^### .*?\((CWE-\d+),", message, re.M):
                if cwe in cards:
                    checked += 1
                    self.assertIn(f'<kaynak belge="cwe/{cwe}-', message)
        self.assertGreaterEqual(checked, 5)

    def test_batch_size_zero_keeps_single_message(self):
        messages, count = self.module.review_messages("kod", self.BATCH_SOURCE, batch_size=0)
        self.assertEqual((len(messages), count), (1, 7))
        self.assertIn('"**Özet:**"', messages[0])

    def test_candidate_limit_is_reported(self):
        messages, count = self.module.review_messages("kod", self.BATCH_SOURCE, batch_size=3, max_candidates=4)
        self.assertEqual((count, len(messages)), (7, 2))
        self.assertIn("+3 aday sınır nedeniyle incelenmedi", messages[-1])

    def test_cli_verdict_summary_counts_model_verdicts(self):
        answer = "### A\nKarar: Risk\n\n### B\n**Karar:** Güvenli\n\n### C\nKarar: Belirsiz\n### D\nKarar: Risk"
        summary = load_cli().verdict_summary(answer)
        self.assertIn("Risk 2, Güvenli 1, Belirsiz 1 (toplam 4 karar)", summary)

    def test_model_params_are_reproducible(self):
        params = json.loads(build_openwebui.MODEL_OUTPUT.read_text(encoding="utf-8"))[0]["params"]
        self.assertEqual((params["temperature"], params["seed"]), (0, 42))
        self.assertNotIn("Özet", params["system"])
        self.assertTrue(re.search(r"\[ZERODAY_AST_FACTS\]", params["system"]))


if __name__ == "__main__":
    unittest.main()
