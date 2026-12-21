"""Database models and validation schemas.

We use the built‑in ``sqlite3`` module for the initial prototype, so no external ORM is required.
Pydantic models can be defined here to validate data before persisting it.
"""

from dataclasses import dataclass
from typing import Optional

# Example dataclass that could be converted to a table schema later.
@dataclass
class AgentRecord:
    id: int
    name: str
    description: Optional[str] = None
