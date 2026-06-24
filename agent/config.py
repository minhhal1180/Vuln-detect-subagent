"""Central config. Override anything via environment variables."""
import os

# vLLM OpenAI-compatible endpoint serving the analyzer model.
VLLM_BASE_URL = os.getenv("VLLM_BASE_URL", "http://localhost:8000/v1")
SERVED_MODEL = os.getenv("SERVED_MODEL", "qwen2.5-coder-3b-memsafe-v6")  # == vllm --served-model-name

# The C/C++ repository the Context_Retriever greps for missing symbols.
REPO_PATH = os.getenv("CPP_REPO_PATH", ".")

# Hard cap on group-chat turns (≈ 3 analyze->retrieve->re-analyze cycles) — breaks an
# analyzer that keeps abstaining.
HOP_LIMIT = int(os.getenv("HOP_LIMIT", "12"))

# Mem0 scoping.
MEM0_USER = os.getenv("MEM0_USER", "cpp_project")
MEM0_AGENT = os.getenv("MEM0_AGENT", "qwen-v6-analyzer")
MEM0_RUN = os.getenv("MEM0_RUN", "default")

# Local sentence-transformers embedder for Mem0 (no external API). Dims MUST match the model.
MEM0_EMBED_MODEL = os.getenv("MEM0_EMBED_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
MEM0_EMBED_DIMS = int(os.getenv("MEM0_EMBED_DIMS", "384"))
MEM0_FAISS_PATH = os.getenv("MEM0_FAISS_PATH", os.path.join(os.path.dirname(__file__), ".mem0_faiss"))
