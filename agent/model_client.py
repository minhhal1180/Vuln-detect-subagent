"""OpenAIChatCompletionClient pointed at the local vLLM endpoint.

A custom (non-OpenAI) model name requires an explicit `model_info`, or autogen-ext raises on
the unknown model. We keep function_calling=False — control flow is driven by text-substring
triggers in the routing selector, not tool calls.
"""
from autogen_ext.models.openai import OpenAIChatCompletionClient
from autogen_core.models import ModelInfo, ModelFamily

from agent.config import VLLM_BASE_URL, SERVED_MODEL


def build_client() -> OpenAIChatCompletionClient:
    return OpenAIChatCompletionClient(
        model=SERVED_MODEL,             # must equal vllm --served-model-name
        base_url=VLLM_BASE_URL,
        api_key="EMPTY",                # vLLM ignores it
        temperature=0.0,                # deterministic-ish structured output
        max_tokens=1280,
        seed=0,
        model_info=ModelInfo(
            vision=False,
            function_calling=False,
            json_output=False,
            family=ModelFamily.UNKNOWN,
            structured_output=False,
        ),
    )
