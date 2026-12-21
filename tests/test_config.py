import pytest

from core.config import (
    AgentGuardConfigurationError,
    validate_dashboard_api_url,
    validate_server_configuration,
)


def _set_production_environment(monkeypatch, **overrides):
    values = {
        "AGENTGUARD_ENVIRONMENT": "production",
        "AGENTGUARD_EXTERNAL_ADMIN_KEY": "admin-" + "a" * 40,
        "AGENTGUARD_INTEGRATION_SECRET": "integration-" + "b" * 40,
        "AGENTGUARD_AUDIT_DB_PATH": "C:\\AgentGuard\\data\\audit.sqlite3",
        "AGENTGUARD_DEMO_EXECUTION_KEY": "demo-" + "c" * 40,
    }
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return values


def test_production_configuration_requires_strong_distinct_secrets(monkeypatch):
    _set_production_environment(monkeypatch, AGENTGUARD_EXTERNAL_ADMIN_KEY="short")

    with pytest.raises(AgentGuardConfigurationError, match="at least 32 characters"):
        validate_server_configuration()

    values = _set_production_environment(monkeypatch)
    monkeypatch.setenv(
        "AGENTGUARD_EXTERNAL_ADMIN_KEY",
        values["AGENTGUARD_INTEGRATION_SECRET"],
    )
    with pytest.raises(AgentGuardConfigurationError, match="must differ"):
        validate_server_configuration()


@pytest.mark.parametrize("db_path", ["relative\\audit.sqlite3", ":memory:"])
def test_production_configuration_requires_absolute_persistent_database(
    monkeypatch,
    db_path,
):
    _set_production_environment(monkeypatch, AGENTGUARD_AUDIT_DB_PATH=db_path)

    with pytest.raises(AgentGuardConfigurationError, match="absolute persistent path"):
        validate_server_configuration()


def test_production_configuration_reports_missing_names_not_values(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", "do-not-print-this")
    monkeypatch.delenv("AGENTGUARD_INTEGRATION_SECRET", raising=False)
    monkeypatch.delenv("AGENTGUARD_AUDIT_DB_PATH", raising=False)
    monkeypatch.delenv("AGENTGUARD_DEMO_EXECUTION_KEY", raising=False)

    with pytest.raises(AgentGuardConfigurationError) as error:
        validate_server_configuration()

    assert "AGENTGUARD_INTEGRATION_SECRET" in str(error.value)
    assert "AGENTGUARD_AUDIT_DB_PATH" in str(error.value)
    assert "AGENTGUARD_DEMO_EXECUTION_KEY" in str(error.value)
    assert "do-not-print-this" not in str(error.value)


@pytest.mark.parametrize(
    "api_url",
    [
        "http://user:pass@example.com",
        "ftp://example.com",
        "https:///missing-host",
    ],
)
def test_dashboard_api_url_rejects_invalid_urls(api_url):
    with pytest.raises(AgentGuardConfigurationError):
        validate_dashboard_api_url(api_url)


@pytest.mark.parametrize("ttl", ["-1", "not-a-number"])
def test_external_credential_ttl_must_be_a_non_negative_integer(monkeypatch, ttl):
    _set_production_environment(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS", ttl)
    with pytest.raises(AgentGuardConfigurationError, match="non-negative integer"):
        validate_server_configuration()


def test_dashboard_api_url_requires_https_in_production():
    with pytest.raises(AgentGuardConfigurationError, match="must use HTTPS"):
        validate_dashboard_api_url("http://api.example.com", production=True)

    assert (
        validate_dashboard_api_url("https://api.example.com/", production=True)
        == "https://api.example.com"
    )
