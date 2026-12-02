"""Open WebUI teslim dosyalarını depodaki tek kaynaktan üretir.

1. openwebui/functions/zeroday_ast_filter.py: Open WebUI fonksiyonları tek dosya olmalıdır. Motoru
   kopyala-yapıştır ile çoğaltmak yerine taxonomy.py, source_context.py ve risk_candidates.py birleştirilir.
2. openwebui/model/zeroday-guard.json: Workspace → Models → Import ile yüklenen model tanımı;
   sistem talimatı openwebui/model/system-prompt.md dosyasından alınır.

Testler üretilmiş dosyaların kaynakla senkron olduğunu doğrular.

Kullanım: python build_openwebui.py            (dosyaları yazar)
          python build_openwebui.py --check    (fark varsa 1 ile çıkar)
"""

import argparse
import json
from pathlib import Path
import re
import sys

import config

ROOT = Path(__file__).resolve().parent
WEBUI = ROOT / "openwebui"
FILTER_OUTPUT = WEBUI / "functions" / "zeroday_ast_filter.py"
MODEL_OUTPUT = WEBUI / "model" / "zeroday-guard.json"
FILTER_ID = "zeroday_ast_filter"
MODEL_ID = "zeroday-guard"
MODULES = ["taxonomy.py", "grounding.py", "source_context.py", "risk_candidates.py", "knowledge_retrieval.py"]
KNOWLEDGE = WEBUI / "knowledge"
PROJECT_IMPORT = re.compile(r"^(?:from (?:config|ollama_client|source_context|taxonomy|grounding|risk_candidates|consistency|knowledge_retrieval)"
                            r" import .*|import config)\n", re.M)

HEADER = f'''"""
title: Zeroday AST Ön Analizi
author: Gazi Üniversitesi Secure Coding Ekibi
description: Python kodunu çalıştırmadan AST ile tarar; SQLi, komut/kod enjeksiyonu, SSRF, XXE, Zip Slip ve diğer OWASP adaylarını satır, CWE ve OWASP koduyla modele bağlam olarak ekler.
version: {config.REPORT_VERSION}.0.0
licence: MIT
required_open_webui_version: 0.5.0
"""
# BU DOSYA OTOMATİK ÜRETİLİR. Düzenlemeyin: python build_openwebui.py
# Güvenlik: kod yalnızca ast.parse ile ayrıştırılır; exec/eval/import/subprocess/ağ erişimi yoktur.

import ast
import json
import re
import secrets
from types import SimpleNamespace


class AnalysisError(Exception):
    def __init__(self, message, raw_response=None):
        super().__init__(message)
        self.raw_response = raw_response


config = SimpleNamespace(CHUNK_SOURCE_BYTES={config.CHUNK_SOURCE_BYTES}, RELATED_CONTEXT_BYTES={config.RELATED_CONTEXT_BYTES},
                         MAX_CHUNKS={config.MAX_CHUNKS})
'''

SUGGESTIONS = [
    "Bu Python kodunu güvenlik açısından incele:\n```python\nimport sqlite3\n\ndef find_user(db, name):\n    return db.execute(f\"SELECT * FROM users WHERE name = '{name}'\").fetchall()\n```",
    "pickle.loads neden tehlikelidir ve yerine ne kullanmalıyım?",
    "OWASP A10 SSRF nedir? Python'da nasıl önlenir?",
    "Prompt injection (OWASP LLM01) bir kod inceleme asistanını nasıl etkiler?",
]


def strip_module(text):
    return PROJECT_IMPORT.sub("", text).strip() + "\n"


def knowledge_documents():
    return {p.relative_to(KNOWLEDGE).as_posix(): p.read_text(encoding="utf-8").replace("\r\n", "\n")
            for p in sorted(KNOWLEDGE.rglob("*.md"))}


def build_filter():
    parts = [HEADER]
    for name in MODULES:
        parts.append(f"\n\n# ===== {name} =====\n")
        parts.append(strip_module((ROOT / name).read_text(encoding="utf-8")))
    # Bilgi tabanı filtreye veri olarak gömülür (filtre içi RAG); Open WebUI Knowledge'a yüklenen belgelerle aynıdır.
    parts.append("\n\n# ===== openwebui/knowledge (gömülü bilgi tabanı) =====\n")
    parts.append(f"KNOWLEDGE_DOCS = json.loads({json.dumps(json.dumps(knowledge_documents(), ensure_ascii=False), ensure_ascii=False)})\n")
    parts.append("\n\n")
    parts.append((WEBUI / "src" / "filter_body.py").read_text(encoding="utf-8"))
    return "".join(parts).replace("\r\n", "\n")


def build_model():
    system = (WEBUI / "model" / "system-prompt.md").read_text(encoding="utf-8").replace("\r\n", "\n").strip()
    model = {
        "id": MODEL_ID,
        "base_model_id": config.OLLAMA_MODEL,
        "name": "Zeroday Guard",
        "meta": {
            "profile_image_url": "/static/favicon.png",
            "description": "Çevrimdışı Python güvenlik kod inceleme asistanı: qwen2.5:3b + OWASP/CWE RAG bilgi tabanı + AST ön analiz filtresi.",
            "capabilities": {"vision": False, "file_upload": True, "web_search": False,
                             "image_generation": False, "code_interpreter": False, "citations": True},
            "suggestion_prompts": [{"content": text} for text in SUGGESTIONS],
            "tags": [{"name": "security"}, {"name": "owasp"}],
            "filterIds": [FILTER_ID],
            "toolIds": [],
            "knowledge": [],
        },
        # CPU için: 8K bağlam = sistem + RAG parçaları + kod + AST olguları; sıcaklık 0 + sabit tohum tekrarlanabilirlik sağlar.
        "params": {"system": system, "temperature": 0, "seed": 42, "top_p": 0.9, "num_ctx": 8192,
                   "num_predict": 1536, "repeat_penalty": 1.1},
        "access_control": None,
        "is_active": True,
    }
    return json.dumps([model], ensure_ascii=False, indent=2) + "\n"


OUTPUTS = {FILTER_OUTPUT: build_filter, MODEL_OUTPUT: build_model}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    stale = []
    for path, builder in OUTPUTS.items():
        content = builder()
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                stale.append(path.relative_to(ROOT).as_posix())
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print(f"Yazıldı: {path.relative_to(ROOT).as_posix()} ({len(content.encode('utf-8'))} bayt)")
    if stale:
        print("Güncel değil: " + ", ".join(stale) + " — python build_openwebui.py çalıştırın.")
        return 1
    if args.check:
        print("Open WebUI dosyaları güncel.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
