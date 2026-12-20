"""
Agentic LLM MCP Threat Emulator -- Configuration

Local URLs match the standard splunk-mcp-llm-siemulator stack; credentials are required.
Override any value via environment variable or .env file.
"""

import os

# ── Splunk ────────────────────────────────────────────────────────────────────
# URL defaults match the standard SIEMulator Compose stack.
# Supply credentials from the selected lab's private .env.
SPLUNK_HEC_URL    = os.environ.get("SPLUNK_HEC_URL",   "http://localhost:8088/services/collector/event")
SPLUNK_HEC_TOKEN  = os.environ.get("SPLUNK_HEC_TOKEN", "")
SPLUNK_REST_URL   = os.environ.get("SPLUNK_REST_URL",  "https://localhost:8089")
SPLUNK_USER       = os.environ.get("SPLUNK_USER",      "admin")
SPLUNK_PASSWORD   = os.environ.get("SPLUNK_PASSWORD",  "")
SPLUNK_INDEX      = os.environ.get("SPLUNK_INDEX",     "agent")
SPLUNK_SOURCETYPE = os.environ.get("SPLUNK_SOURCETYPE","agent:workflow")

# ── Ollama (local) ────────────────────────────────────────────────────────────
OLLAMA_URL     = os.environ.get("OLLAMA_URL",   "http://localhost:11434/api/generate")
OLLAMA_TAGS    = os.environ.get("OLLAMA_TAGS",  "http://localhost:11434/api/tags")
OLLAMA_MODEL   = os.environ.get("OLLAMA_MODEL", "llama3.2:latest")
OLLAMA_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "60"))

# ── Bifrost LLM Gateway ───────────────────────────────────────────────────────
BIFROST_URL     = os.environ.get("BIFROST_URL",     "http://localhost:8090")
BIFROST_API_KEY = os.environ.get("BIFROST_API_KEY", "")
BIFROST_MODEL   = os.environ.get("BIFROST_MODEL",   "ollama/llama3.2")
BIFROST_TIMEOUT = int(os.environ.get("BIFROST_TIMEOUT", "60"))

# ── LiteLLM Gateway ───────────────────────────────────────────────────────────
LITELLM_URL     = os.environ.get("LITELLM_URL",     "http://localhost:4001")
LITELLM_API_KEY = os.environ.get("LITELLM_API_KEY", "")
LITELLM_MODEL   = os.environ.get("LITELLM_MODEL",   "llama3.2")
LITELLM_TIMEOUT = int(os.environ.get("LITELLM_TIMEOUT", "60"))

# ── MCP server ────────────────────────────────────────────────────────────────
MCP_URL     = os.environ.get("MCP_URL",     "http://localhost:3456")
MCP_TIMEOUT = int(os.environ.get("MCP_TIMEOUT", "15"))

# ── Logging ───────────────────────────────────────────────────────────────────
LOG_DIR        = os.environ.get("LOG_DIR",  "./logs")
LOG_FILE       = "agent.log"
HEC_BATCH_SIZE = int(os.environ.get("HEC_BATCH_SIZE", "10"))
