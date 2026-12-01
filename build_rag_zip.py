"""Teslim dosyası rag.zip'i depodaki kaynaklardan üretir.

İçerik (zip içinde tek klasör: rag/):
  TUTORIAL.md            Ollama / Ubuntu WSL / Open WebUI'de RAG'ı gömme ve çalıştırma rehberi (örnek çıktılarla)
  LICENSE                MIT
  KNOWLEDGE-INDEX.md     bilgi tabanının içindekiler tablosu
  knowledge/             46 Markdown belge (RAG bilgi tabanı)
  zeroday_rag.py         bağımsız CLI: index / search / ask / review / eval (yalnız Python stdlib)
  zeroday_ast_filter.py  AST motoru + filtre içi RAG (Open WebUI Function olarak da yapıştırılır)
  model/                 Open WebUI model tanımı ve sistem talimatı
  eval/                  geri getirme soru setleri (geliştirme + holdout)
  examples/              örnek Python dosyaları (güvensiz ve güvenli)

Zip her çalıştırmada aynı içerikle üretilir (sıralı adlar, sabit zaman damgası, LF satır sonu).

Kullanım: python build_rag_zip.py            (rag.zip yazar)
          python build_rag_zip.py --check    (zip kaynaklarla aynı değilse 1 ile çıkar)
"""

import argparse
from pathlib import Path
import sys
import zipfile

import build_openwebui

ROOT = Path(__file__).resolve().parent
WEBUI = ROOT / "openwebui"
OUTPUT = ROOT / "rag.zip"
PREFIX = "rag/"
TIMESTAMP = (2026, 12, 1, 0, 0, 0)
EXECUTABLE = {"rag/zeroday_rag.py"}


def sources():
    """{zip içindeki yol: kaynak dosya}"""
    files = {
        "TUTORIAL.md": WEBUI / "TUTORIAL.md",
        "LICENSE": ROOT / "LICENSE",
        "KNOWLEDGE-INDEX.md": WEBUI / "KNOWLEDGE-INDEX.md",
        "zeroday_rag.py": WEBUI / "cli" / "zeroday_rag.py",
        "zeroday_ast_filter.py": build_openwebui.FILTER_OUTPUT,
        "model/zeroday-guard.json": build_openwebui.MODEL_OUTPUT,
        "model/system-prompt.md": WEBUI / "model" / "system-prompt.md",
        "eval/questions.json": WEBUI / "rag_eval" / "questions.json",
        "eval/questions_holdout.json": WEBUI / "rag_eval" / "questions_holdout.json",
    }
    for path in sorted((WEBUI / "examples").glob("*.py")):
        files[f"examples/{path.name}"] = path
    for path in sorted((WEBUI / "knowledge").rglob("*.md")):
        files["knowledge/" + path.relative_to(WEBUI / "knowledge").as_posix()] = path
    return {PREFIX + name: path for name, path in sorted(files.items())}


def contents():
    return {name: path.read_bytes().replace(b"\r\n", b"\n") for name, path in sources().items()}


def write(path=OUTPUT):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in contents().items():
            info = zipfile.ZipInfo(name, date_time=TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name in EXECUTABLE else 0o644) << 16
            archive.writestr(info, data)


def stale(path=OUTPUT):
    """Zip'teki dosyalar kaynaklarla birebir aynı mı? (sıkıştırma baytları değil, içerik karşılaştırılır)"""
    if not path.exists():
        return ["rag.zip yok"]
    expected = contents()
    with zipfile.ZipFile(path) as archive:
        actual = {name: archive.read(name) for name in archive.namelist()}
    problems = [f"eksik: {n}" for n in expected if n not in actual]
    problems += [f"fazla: {n}" for n in actual if n not in expected]
    problems += [f"farklı: {n}" for n in expected if n in actual and actual[n] != expected[n]]
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        problems = stale()
        if problems:
            print("rag.zip güncel değil — python build_rag_zip.py çalıştırın:\n  " + "\n  ".join(problems[:20]))
            return 1
        print(f"rag.zip güncel ({len(contents())} dosya).")
        return 0
    write()
    print(f"Yazıldı: rag.zip ({len(contents())} dosya, {OUTPUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
