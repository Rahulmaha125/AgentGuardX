"""Standalone script to verify Groq API connectivity.

The script:
  * Loads environment variables from the project‑root ``.env`` file.
  * Checks that ``GROQ_API_KEY`` is present (without printing its value).
  * Instantiates a ``ChatGroq`` client using ``integrations.groq_client``.
  * Sends a deterministic test prompt.
  * Prints only the model response and a clear success/failure indicator.

All exceptions are caught and reported with a concise, non‑secret‑revealing
message.
"""

import sys
from pathlib import Path

# Add the project root (D:\AgentGuard) to the import path.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(PROJECT_ROOT))

# Load environment variables – this import triggers ``core.config`` which uses
# ``python-dotenv`` to read ``.env`` located at the project root.
from core import config  # noqa: F401 – side‑effect import

from os import getenv
from integrations.groq_client import get_groq_chat
from langchain_core.messages import HumanMessage

def main() -> None:
    # Verify the API key is defined; do not expose its value.
    if not getenv("GROQ_API_KEY"):
        print("❌ Failure: GROQ_API_KEY not set in environment.")
        sys.exit(1)

    try:
        chat = get_groq_chat()
        prompt = "Reply with exactly: AgentGuard Groq connection successful."
        response = chat.invoke([HumanMessage(content=prompt)])
        # The response object from LangChain typically has a ``content`` attribute.
        result = getattr(response, "content", str(response)).strip()
        print(result)
        if "AgentGuard Groq connection successful." in result:
            print("✅ Success")
        else:
            print("⚠️ Unexpected response – connection appears to work but message differ.")
    except Exception as exc:  # Broad catch – safe for a test script.
        # Do not expose credentials or internal request details.
        print(f"❌ Failure: {type(exc).__name__}. Please check your environment and API credentials.")
        sys.exit(1)

if __name__ == "__main__":
    main()
