"""Groq integration wrapper.

Provides a thin convenience wrapper around the ``langchain_groq``
ChatGroq class. The wrapper reads ``GROQ_API_KEY`` and ``GROQ_MODEL``
from the environment (populated via ``python-dotenv``) and returns a
ready‑to‑use LangChain chat model.
"""

import os


from langchain_groq import ChatGroq


def get_groq_chat() -> ChatGroq:
    """Create a ``ChatGroq`` instance using environment configuration.

    Expected environment variables:
    - ``GROQ_API_KEY`` (required): your Groq secret key.
    - ``GROQ_MODEL`` (optional): model identifier. Defaults to
      ``openai/gpt-oss-20b`` as requested.
    """
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        raise RuntimeError("GROQ_API_KEY not set in environment")

    # Default model per project requirement.
    model = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b")
    return ChatGroq(temperature=0, model=model, api_key=api_key)
