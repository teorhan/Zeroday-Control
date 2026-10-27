"""Uygulamanın merkezi ayarları."""

import os

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:3b")
# Adres kullanıcı girdisinden alınmaz; yalnızca yerel servise bağlanılır.
OLLAMA_URL = "http://localhost:11434"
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
REPORT_VERSION = 6
MAX_CANDIDATES_PER_CHUNK = 32
