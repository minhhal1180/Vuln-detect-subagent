"""Qwen_Analyzer — the only LLM agent. vLLM-served Qwen-v6 under the .up6 contract, with
recalled Mem0 experiences injected into the system prompt as hints."""
from autogen_agentchat.agents import AssistantAgent

from agent.prompts import up6_system


def build_analyzer(client, memory_hints: str = "") -> AssistantAgent:
    system = up6_system()
    if memory_hints.strip():
        system = (system + "\n\n[MEMORY — prior experiences on similar code; treat as HINTS and "
                  "verify against THIS fragment, do not copy a verdict]:\n" + memory_hints.strip())
    return AssistantAgent(
        name="Qwen_Analyzer",
        model_client=client,
        system_message=system,
        model_client_stream=False,
    )
