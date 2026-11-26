"""The protected agent network: LLM agents that run the store.

Imports nothing from ``blast_radius``. Its only integration with the gateway is configuration: a
URL for tools (MCP) and for the model (OpenAI-compatible), and one key per agent. A CrewAI or
LangGraph network would be wired up the same way.
"""
