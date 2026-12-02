"""Türkçe uyumlu, bağımlılıksız bilgi tabanı geri getirme (filtre içi RAG).

Open WebUI'nin varsayılan gömme modeli (all-MiniLM-L6-v2) İngilizce ağırlıklıdır ve reranker yokken
son sıralamayı yalnız bu model yapar; Türkçe sorularda doğru belge ilk 5'te ~%76 bulunur. Bu modül
ek model indirmeden çalışan sözcüksel bir geri getiricidir:
- Bölüm (## başlığı) düzeyinde parçalar; her parçanın başına belge başlığı eklenir.
- Türkçe çekim eklerine karşı kelimeler 6 karakterlik köke kısaltılır.
- Küçük bir eş anlamlı sözlüğü Türkçe/İngilizce terimleri aynı köke bağlar (şifre ↔ parola ↔ password).
- Kod incelemesinde AST kategorisi doğrudan ilgili CWE kartına yönlendirilir (kesin eşleşme).

build_openwebui.py bu modülü ve bilgi tabanını Open WebUI filtresine gömer; rag_eval.py aynı kodu ölçer.
"""

import math
import re
from collections import Counter

# AST kategorisi → CWE kartı (openwebui/knowledge/cwe/ altındaki dosya adı öneki).
CATEGORY_CARDS = {
    "sql_injection": "CWE-89-", "command_injection": "CWE-78-", "code_injection": "CWE-94-",
    "path_traversal": "CWE-22-", "archive_extraction": "CWE-22-", "unsafe_deserialization": "CWE-502-",
    "hardcoded_secret": "CWE-798-", "weak_randomness": "CWE-338-", "unsafe_file": "CWE-377-",
    "access_control": "CWE-862-", "tls_verification": "CWE-295-", "ssrf": "CWE-918-",
    "weak_hash": "CWE-328-", "ssti": "CWE-1336-", "debug_mode": "CWE-489-", "xxe": "CWE-611-",
    "jwt_verification": "CWE-347-",
}
# Kod incelemesinde kartın bu bölümleri eklenir: yanlış alarmı ayırt etme + güvenli düzeltme.
REVIEW_SECTIONS = ("Yanlış alarm", "Güvenli", "Düzeltme")

SYNONYMS = [
    ("şifre", "parola", "password", "passwd", "credential"),
    ("açık", "zafiyet", "vulnerability", "güvenlik açığı", "risk"),
    ("rastgele", "random", "randomness", "rastgelelik"),
    ("sorgu", "query", "sql"),
    ("komut", "command", "shell", "kabuk"),
    ("dosya yolu", "path", "dizin", "directory", "traversal"),
    ("anahtar", "key", "secret", "token"),
    ("sertifika", "certificate", "tls", "ssl"),
    ("yetki", "authorization", "erişim", "access", "izin"),
    ("özet", "hash", "md5", "sha1"),
    ("şablon", "template", "jinja", "ssti"),
    ("arşiv", "archive", "zip", "tar", "extractall"),
    ("yorum", "comment", "talimat", "instruction", "prompt"),
    ("yapay zeka", "yapay zekâ", "ai", "llm", "model", "asistan"),
]
STOPWORDS = {"ve", "ile", "bir", "bu", "şu", "mı", "mi", "mu", "mü", "ne", "nasıl", "neden", "için", "de", "da",
             "ki", "ya", "the", "a", "an", "is", "of", "to", "in", "and", "or", "what", "how", "my", "ben", "benim",
             "kodu", "kod", "kullanmak", "kullanıyorum", "yeterli", "olur", "var", "nedir"}


def stem(word):
    return word[:6]


_SYNONYM_STEM = {}
for group in SYNONYMS:
    root = "syn_" + stem(group[0].split()[0])
    for term in group:
        for word in term.split():
            _SYNONYM_STEM.setdefault(stem(word.casefold()), root)
# 4+ karakterli kökler önek olarak eşleşir ("şifresini" → "şifre"); kısa terimler (ai, key, tar, sql) yalnız tam eşleşir.
_PREFIXES = sorted((k for k in _SYNONYM_STEM if len(k) >= 4), key=len, reverse=True)


def synonym(token):
    if token in _SYNONYM_STEM:
        return _SYNONYM_STEM[token]
    return next((_SYNONYM_STEM[p] for p in _PREFIXES if token.startswith(p)), None)


def tokens(text):
    words = [w for w in re.findall(r"[\w\-\.]+", text.casefold()) if len(w) > 1 and w not in STOPWORDS]
    result = []
    for word in words:
        s = stem(word)
        result.append(s)
        root = synonym(s)
        if root:
            result.append(root)
    return result


def split_sections(name, text):
    """Belgeyi ## başlıklarından böler; her bölüm belge başlığını ve anahtar kelimeleri bağlam olarak taşır."""
    title = next((line[2:].strip() for line in text.splitlines() if line.startswith("# ")), name)
    keywords = next((line for line in text.splitlines() if line.startswith("Anahtar kelimeler:")), "")
    parts = re.split(r"\n(?=## )", text)
    sections = []
    for part in parts[1:] or parts:
        heading = part.splitlines()[0].lstrip("# ").strip()
        sections.append({"doc": name, "title": title, "heading": heading, "text": part.strip(),
                         "index_text": f"{title}\n{keywords}\n{part}"})
    return sections


class BM25:
    """Türkçe uyumlu BM25: metinler tokens() ile köklenir ve eş anlamlılarla genişletilir."""

    def __init__(self, texts, k1=1.5, b=0.75):
        self.docs = [Counter(tokens(t)) for t in texts]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lengths) / max(1, len(self.lengths))
        frequency = Counter(term for d in self.docs for term in d)
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in frequency.items()}
        self.k1, self.b = k1, b

    def scores(self, query):
        terms = tokens(query)
        result = []
        for doc, length in zip(self.docs, self.lengths):
            score = 0.0
            for t in terms:
                tf = doc.get(t)
                if tf:
                    score += self.idf[t] * tf * (self.k1 + 1) / (tf + self.k1 * (1 - self.b + self.b * length / self.avg))
            result.append(score)
        return result


class Index(BM25):
    def __init__(self, documents, k1=1.5, b=0.75):
        """documents: {göreli_yol: markdown_metni}"""
        self.sections = [s for name, text in sorted(documents.items()) for s in split_sections(name, text)]
        super().__init__([s["index_text"] for s in self.sections], k1, b)

    def search(self, query, k=3, max_per_doc=2):
        query_scores = self.scores(query)
        scored = sorted(range(len(self.sections)), key=query_scores.__getitem__, reverse=True)
        chosen, per_doc = [], Counter()
        for i in scored:
            if query_scores[i] <= 0 or len(chosen) >= k:
                break
            if per_doc[self.sections[i]["doc"]] >= max_per_doc:
                continue
            per_doc[self.sections[i]["doc"]] += 1
            chosen.append(self.sections[i])
        return chosen

    def card_sections(self, category):
        prefix = CATEGORY_CARDS.get(category)
        if not prefix:
            return []
        return [s for s in self.sections if s["doc"].split("/")[-1].startswith(prefix)
                and any(name in s["heading"] for name in REVIEW_SECTIONS)]


SEPARATORS = ["\n\n", "\n", " ", ""]


def split_text(text, size, overlap, separators=SEPARATORS):
    """LangChain RecursiveCharacterTextSplitter'ın sade bir eşleniği (Open WebUI varsayılan parçalayıcısı)."""
    if len(text) <= size:
        return [text] if text.strip() else []
    separator = next((s for s in separators if s == "" or s in text), "")
    pieces = list(text) if separator == "" else text.split(separator)
    rest = separators[separators.index(separator) + 1:] if separator in separators else [""]
    chunks, current = [], ""
    for piece in pieces:
        if len(piece) > size:
            if current.strip():
                chunks.append(current)
            current = ""
            chunks.extend(split_text(piece, size, overlap, rest))
            continue
        candidate = current + separator + piece if current else piece
        if len(candidate) <= size:
            current = candidate
        else:
            if current.strip():
                chunks.append(current)
            tail = current[-overlap:] if overlap else ""
            tail = tail[tail.find(separator) + len(separator):] if separator and separator in tail else tail
            current = (tail + separator + piece) if tail and len(tail + separator + piece) <= size else piece
    if current.strip():
        chunks.append(current)
    return chunks


def normalize(vector):
    norm = math.sqrt(sum(x * x for x in vector)) or 1.0
    return [x / norm for x in vector]


def ranking(scores):
    return sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)


def rrf(*rankings, k=60, weights=None):
    """Reciprocal Rank Fusion: farklı sıralamaları puan ölçeğinden bağımsız birleştirir (hybrid search)."""
    fused = Counter()
    for order, weight in zip(rankings, weights or [1] * len(rankings)):
        for position, index in enumerate(order):
            fused[index] += weight / (k + position + 1)
    return [i for i, _ in fused.most_common()]


_GROUPS = {"syn_" + stem(group[0].split()[0]): group for group in SYNONYMS}


def expand_query(query):
    """Gömme modeli için sorguyu eş anlamlılarla (çoğu İngilizce) genişletir.

    İngilizce ağırlıklı gömme modelleri (nomic-embed-text, MiniLM) "şifresini" kelimesini "password" ile
    eşleştiremez; sözlükteki karşılıklar sorguya eklenince Türkçe soruların dense isabeti artar.
    """
    roots = dict.fromkeys(t for t in tokens(query) if t.startswith("syn_"))
    extra = [term for root in roots for term in _GROUPS.get(root, ())]
    return query + (" (" + ", ".join(extra) + ")" if extra else "")


def format_block(sections, max_chars):
    """Seçilen bölümleri kaynak adıyla, toplam karakter bütçesini aşmadan birleştirir."""
    parts, used = [], 0
    for section in sections:
        piece = f"<kaynak belge=\"{section['doc']}\">\n{section['text']}\n</kaynak>"
        if used + len(piece) > max_chars:
            remaining = max_chars - used - 40
            if remaining > 300:
                parts.append(piece[:remaining] + "\n…</kaynak>")
            break
        parts.append(piece)
        used += len(piece)
    return "\n".join(parts)
