# AgentGuard Phase 4 Framework Compatibility

## Source
Module 4 – `tests/framework_compatibility/test_framework_compatibility.py` (22 tests, PASS).

## Classification evidence
Framework support is classified from `integrations/framework_registry.py` (`build_default_framework_registry`) plus import-guard availability flags, verified by executing the adapter tests against the real registry.

| Framework | Adapter | Dependencies | Compatibility | Integration | Notes |
|-----------|---------|--------------|---------------|-------------|-------|
| langgraph | `LangGraphAgentGuard` | installed | supported | implemented | protect_tool/enforce_and_execute/is_authorized/authorize_request |
| custom_python | `CustomPythonGuard` | n/a | supported | implemented | guard decorator, pre-execution authorization |
| rest | `RestAgentClient` / `RestAuthMiddleware` | n/a | supported | implemented | HMAC-SHA256 signing, nonce replay protection |
| langchain | `LangChainAgentGuard` | not installed | PARTIAL | implemented (guard) | import guard; raises at use if `langchain` missing |
| crewai | `CrewAIAgentGuard` | not installed | PARTIAL | implemented (guard) | import guard |
| autogen | (adapter) | not installed | PARTIAL | implemented (guard) | import guard |
| openai_agents | (adapter) | not installed | PARTIAL | implemented (guard) | import guard |

- **Supported / implemented:** 3 frameworks (langgraph, custom_python, rest).
- **PARTIAL (dependency missing):** 4 frameworks (langchain, crewai, autogen, openai_agents). Adapters are registered but guarded; they instantiate but raise at use time if the underlying package is absent.
- **Total registered frameworks:** 7.

## Ecosystem isolation
External ecosystem isolation verified: PARTIAL adapters never silently enable unsupported frameworks; missing dependencies degrade gracefully rather than granting implicit access. `RuntimeEnforcer` protects only calls routed through AgentGuard; direct external tool calls that bypass AgentGuard are not intercepted (documented Phase 1 limitation, not a regression).

## Command
```
D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/framework_compatibility\ -v
```
