"""CyberGuardian core package.

Modules:
    contracts   - shared Pydantic models (findings, scans, agent protocol, remediation)
    rules       - check catalogue and deterministic scoring
    scanners    - website / GitHub scanners and the SSRF-safe HTTP client
    collectors  - Windows security collectors (read-only) and evaluators
    ai          - provider-independent AI abstraction, redaction, prompt-injection defences
    remediation - allow-listed actions and the policy engine
    storage     - JSON / SQLite / PostgreSQL backends
    reports     - Markdown / HTML / JSON report rendering
"""

__version__ = "0.1.0"

SCHEMA_VERSION = 1
