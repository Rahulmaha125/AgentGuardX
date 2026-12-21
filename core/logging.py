"""Centralised logger for AgentGuard.

The logger is deliberately lightweight – it simply configures a standard library
``logging`` logger with a consistent format that downstream modules can import.
No file handlers are added by default; the application entry‑point can attach
handlers as needed (e.g., to a file or stdout).
"""

import logging

LOGGER_NAME = "agentguard"

def get_logger(name: str = "") -> logging.Logger:
    """Return a logger scoped to *name* under the AgentGuard namespace.

    Parameters
    ----------
    name: str, optional
        The sub‑module name. An empty string yields the root ``agentguard``
        logger.
    """
    logger = logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)
    if not logger.handlers:
        # Configure a default console handler only once.
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger
