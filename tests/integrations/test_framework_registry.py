"""Tests for integrations.framework_registry - Phase 2 Framework Integration Registry."""

from __future__ import annotations

import pytest

from integrations.framework_registry import (
    FrameworkEntry,
    FrameworkRegistry,
    FrameworkRegistryError,
    build_default_framework_registry,
)


# ---------------------------------------------------------------------------
# FrameworkEntry
# ---------------------------------------------------------------------------


def test_framework_entry_is_available_implemented():
    entry = FrameworkEntry(
        framework_name="testfw",
        version="1.0",
        compatibility_status="supported",
        supported_capabilities=("cap-a",),
        integration_status="implemented",
    )
    assert entry.is_available is True
    assert entry.is_partial is False


def test_framework_entry_is_partial():
    entry = FrameworkEntry(
        framework_name="testfw",
        version="not installed",
        compatibility_status="PARTIAL",
        supported_capabilities=("cap-a",),
        integration_status="not_implemented",
    )
    assert entry.is_available is False
    assert entry.is_partial is True


# ---------------------------------------------------------------------------
# FrameworkRegistry registration & lookup
# ---------------------------------------------------------------------------


def test_register_and_get_entry():
    reg = FrameworkRegistry()
    entry = FrameworkEntry(
        framework_name="testfw",
        version="1.0",
        compatibility_status="supported",
        supported_capabilities=("cap-a",),
        integration_status="implemented",
    )
    reg.register(entry)
    fetched = reg.get_entry("testfw")
    assert fetched is not None
    assert fetched.framework_name == "testfw"


def test_register_duplicate_raises():
    reg = FrameworkRegistry()
    entry = FrameworkEntry(
        framework_name="testfw",
        version="1.0",
        compatibility_status="supported",
        supported_capabilities=(),
        integration_status="implemented",
    )
    reg.register(entry)
    with pytest.raises(FrameworkRegistryError):
        reg.register(entry)


def test_get_entry_case_insensitive():
    reg = FrameworkRegistry()
    entry = FrameworkEntry(
        framework_name="LangGraph",
        version="1.0",
        compatibility_status="supported",
        supported_capabilities=(),
        integration_status="implemented",
    )
    reg.register(entry)
    assert reg.get_entry("langgraph") is not None
    assert reg.get_entry("LANGGRAPH") is not None


def test_get_entry_unknown_returns_none():
    reg = FrameworkRegistry()
    assert reg.get_entry("nonexistent") is None


def test_list_frameworks_sorted():
    reg = FrameworkRegistry()
    for name in ["zeta", "alpha", "mid"]:
        reg.register(
            FrameworkEntry(
                framework_name=name,
                version="1.0",
                compatibility_status="supported",
                supported_capabilities=(),
                integration_status="implemented",
            )
        )
    assert reg.list_frameworks() == ["alpha", "mid", "zeta"]


# ---------------------------------------------------------------------------
# Adapter lookup
# ---------------------------------------------------------------------------


def test_get_adapter_not_implemented_raises():
    reg = FrameworkRegistry()
    reg.register(
        FrameworkEntry(
            framework_name="langchain",
            version="not installed",
            compatibility_status="PARTIAL",
            supported_capabilities=(),
            integration_status="not_implemented",
        )
    )
    with pytest.raises(FrameworkRegistryError):
        reg.get_adapter("langchain")


def test_get_adapter_unknown_raises():
    reg = FrameworkRegistry()
    with pytest.raises(FrameworkRegistryError):
        reg.get_adapter("nonexistent")


# ---------------------------------------------------------------------------
# is_available / is_partial
# ---------------------------------------------------------------------------


def test_is_available_and_is_partial():
    reg = FrameworkRegistry()
    reg.register(
        FrameworkEntry(
            framework_name="langgraph",
            version="installed",
            compatibility_status="supported",
            supported_capabilities=(),
            integration_status="implemented",
        )
    )
    reg.register(
        FrameworkEntry(
            framework_name="langchain",
            version="not installed",
            compatibility_status="PARTIAL",
            supported_capabilities=(),
            integration_status="not_implemented",
        )
    )
    assert reg.is_available("langgraph") is True
    assert reg.is_available("langchain") is False
    assert reg.is_partial("langchain") is True
    assert reg.is_partial("langgraph") is False


# ---------------------------------------------------------------------------
# build_default_framework_registry
# ---------------------------------------------------------------------------


def test_default_registry_contains_all_frameworks():
    reg = build_default_framework_registry()
    names = reg.list_frameworks()
    for expected in [
        "langgraph",
        "custom_python",
        "langchain",
        "crewai",
        "autogen",
        "openai_agents",
        "rest",
    ]:
        assert expected in names, f"missing {expected}"


def test_default_registry_available_frameworks():
    reg = build_default_framework_registry()
    available = reg.list_available_frameworks()
    assert "langgraph" in available
    assert "custom_python" in available
    assert "rest" in available
    assert "langchain" not in available


def test_default_registry_partial_frameworks():
    reg = build_default_framework_registry()
    for name in ["langchain", "crewai", "autogen", "openai_agents"]:
        assert reg.is_partial(name) is True


def test_default_registry_status_report():
    reg = build_default_framework_registry()
    report = reg.status_report()
    assert "langgraph" in report
    assert report["langgraph"]["compatibility_status"] == "supported"
    assert report["langchain"]["compatibility_status"] == "PARTIAL"
    assert report["langchain"]["is_partial"] is True


def test_default_registry_bypass_notices():
    reg = build_default_framework_registry()
    notices = reg.bypass_notices()
    assert "langgraph" in notices
    assert "custom_python" in notices
