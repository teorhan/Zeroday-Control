"""Uygulamanın merkezi ayarları."""

import os
from urllib.parse import urlsplit

# Codex/kod-özel model yerine CPU'da çalışan genel amaçlı küçük model kullanılır.
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")

# Kaynak kod yalnızca yerel/aynı makinedeki Ollama servisine gönderilebilir.
# Docker içinden çalışırken host.docker.internal veya compose servis adı "ollama" gerekir.
ALLOWED_OLLAMA_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal", "ollama"}
DEFAULT_OLLAMA_URL = "http://localhost:11434"


def validate_ollama_url(value):
    """Ortam değişkeninden gelen adresi yalnızca yerel ana makinelerle sınırlar."""
    parts = urlsplit(value.strip())
    if (parts.scheme != "http" or parts.hostname not in ALLOWED_OLLAMA_HOSTS
            or parts.username or parts.password or parts.query or parts.fragment
            or parts.path not in ("", "/")):
        raise ValueError(
            "OLLAMA_URL yalnızca http://localhost, 127.0.0.1, host.docker.internal veya ollama "
            "ana makinesini gösterebilir; kaynak kod uzak bir servise gönderilmez.")
    port = parts.port or 11434
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"http://{host}:{port}"


OLLAMA_URL = validate_ollama_url(os.getenv("OLLAMA_URL", DEFAULT_OLLAMA_URL))
REQUEST_TIMEOUT = 180
MAX_SOURCE_BYTES = 256_000
MAX_SOURCE_LINES = 8_000
CONTEXT_SIZE = 16384
MAX_OUTPUT_TOKENS = 3072
# UTF-8 bayt sayısı konservatif bir token üst sınırı olarak kullanılır.
PROMPT_BYTE_BUDGET = CONTEXT_SIZE - MAX_OUTPUT_TOKENS - 1024
CHUNK_SOURCE_BYTES = 4000
RELATED_CONTEXT_BYTES = 1600
MAX_CHUNKS = 128
REPORT_VERSION = 7
MAX_CANDIDATES_PER_CHUNK = 32
# OWASP LLM10 (Unbounded Consumption): tek taramanın toplam süresi ve model çağrısı sınırlıdır.
MAX_SCAN_SECONDS = int(os.getenv("MAX_SCAN_SECONDS", "1800"))
MAX_LLM_CALLS = int(os.getenv("MAX_LLM_CALLS", "400"))
