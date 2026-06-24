"""Assemble the SelectorGroupChat with deterministic content-routing + termination.

Termination: the Mem0_Archivist emits the literal TERMINATE after persisting a decided
verdict; MaxMessageTermination(HOP_LIMIT) is the hard cap against an analyzer that keeps
abstaining. The .up6 analyzer prompt never contains the word TERMINATE, so it cannot end
the chat early.
"""
from autogen_agentchat.teams import SelectorGroupChat
from autogen_agentchat.conditions import TextMentionTermination, MaxMessageTermination

from agent.routing import selector_func
from agent.config import HOP_LIMIT


def build_team(client, agents) -> SelectorGroupChat:
    termination = TextMentionTermination("TERMINATE") | MaxMessageTermination(max_messages=HOP_LIMIT)
    return SelectorGroupChat(
        agents,
        model_client=client,            # required by ctor; bypassed whenever selector_func returns a name
        termination_condition=termination,
        selector_func=selector_func,
        allow_repeated_speaker=True,    # analyzer speaks again after a retrieve hop
    )
