# Zeroday Guard Knowledge Base — Index and Category Map (Repository Document; Not Uploaded to the Knowledge Base)

Keywords: index, category, CWE, OWASP Top 10, secure coding, Python security review, mapping

## Purpose of the Knowledge Base

This knowledge base was developed for Zeroday Guard, an assistant that performs static analysis of Python source code.
Each document covers a single topic: CWE cards (cwe/ directory) explain how to identify a vulnerability,
provide insecure and secure Python examples, and describe false positive scenarios.
OWASP Top 10 2021 documents (owasp-top10/) map categories to CWE cards.
OWASP LLM Top 10 2025 documents (owasp-llm-top10/) describe the security risks associated with the AI assistant itself.
Cheat sheet documents (cheatsheets/) summarize defensive coding patterns.
Project documents (proje/) define the response format and analysis methodology.

## Category → CWE → OWASP Mapping

| Category | CWE | OWASP 2021 | Default Risk |
| --- | --- | --- | --- |
| SQL Injection | CWE-89 | A03 Injection | High |
| Command Injection (OS Command Injection) | CWE-78 | A03 Injection | High |
| Code Injection (eval/exec) | CWE-94 | A03 Injection | High |
| Server-Side Template Injection (SSTI) | CWE-1336 | A03 Injection | High |
| Path Traversal and Zip Slip | CWE-22 | A01 Broken Access Control | High |
| Missing Access Control | CWE-862 | A01 Broken Access Control | High |
| Weak Randomness | CWE-338 | A02 Cryptographic Failures | Medium |
| Weak Cryptographic Hash (MD5/SHA-1) | CWE-328 | A02 Cryptographic Failures | Medium |
| Disabled TLS Verification | CWE-295 | A02 Cryptographic Failures | High |
| Insecure Temporary File | CWE-377 | A04 Insecure Design | Medium |
| Enabled Debug Mode | CWE-489 | A05 Security Misconfiguration | Medium |
| XML External Entity (XXE) | CWE-611 | A05 Security Misconfiguration | High |
| Hardcoded Secret | CWE-798 | A07 Identification and Authentication Failures | High |
| Insecure Deserialization (pickle, yaml.load) | CWE-502 | A08 Software and Data Integrity Failures | High |
| Bypassed JWT Signature Verification | CWE-347 | A08 Software and Data Integrity Failures | High |
| Server-Side Request Forgery (SSRF) | CWE-918 | A10 SSRF | High |

## How to Use the Documents

During code review, candidates in the ZERODAY_AST_FACTS block are examined first.
The relevant CWE card is consulted for each candidate's category:
the "How to Identify" section explains the risk, while the "False Positives" section
helps distinguish safe scenarios from actual vulnerabilities.

The response format is defined in the Zeroday Guard system instructions
(openwebui/model/system-prompt.md).

For topics not covered by the knowledge base, no assumptions are made.
Instead, the assistant states "Not found in the knowledge base" and provides
the relevant general secure coding principle.
