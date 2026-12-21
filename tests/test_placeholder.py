"""Test suite for AgentGuard.

Currently contains a single smoke test that verifies the package can be imported
without raising exceptions.
"""

def test_imports():
    import agents
    import core.config
    import core.logging
    import security.policy
    import database.models
    import integrations.groq_client
