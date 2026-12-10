import pytest
from pydantic import ValidationError

from threatfeed.config import Settings

# `_env_file=None` keeps the tests independent from whatever `.env` the developer has locally.


def test_database_url_from_parts() -> None:
    settings = Settings(
        _env_file=None,
        postgres_user="u",
        postgres_password="p",
        postgres_host="db",
        postgres_port=5433,
        postgres_db="tf",
    )

    assert settings.database_url == "postgresql+psycopg://u:p@db:5433/tf"


def test_database_url_escapes_password() -> None:
    # "@", ":" and "/" are reserved inside a URL: unescaped, they break DSN parsing.
    settings = Settings(_env_file=None, postgres_password="p@ss:w/rd")

    assert (
        settings.database_url
        == "postgresql+psycopg://threatfeed:p%40ss%3Aw%2Frd@localhost:5432/threatfeed"
    )


def test_urlhaus_export_cannot_escape_the_export_path() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, urlhaus_export="../../etc/passwd")


def test_abusech_key_accepts_the_old_and_new_env_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_AUTH_KEY", raising=False)

    monkeypatch.setenv("URLHAUS_AUTH_KEY", "old")
    assert Settings(_env_file=None).abusech_auth_key == "old"

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "new")
    assert Settings(_env_file=None).abusech_auth_key == "new"


def test_trusted_proxies_are_empty_by_default() -> None:
    assert Settings(_env_file=None).trusted_proxies == ""


def test_trusted_proxies_are_normalized() -> None:
    settings = Settings(_env_file=None, trusted_proxies=" 172.28.0.2 , 10.0.0.0/8 ,, ::1/128 ")

    assert settings.trusted_proxies == "172.28.0.2,10.0.0.0/8,::1/128"


def test_trusted_proxies_reject_garbage_at_startup() -> None:
    with pytest.raises(ValidationError, match="trusted proxy"):
        Settings(_env_file=None, trusted_proxies="localhost")


def test_database_url_accepts_an_explicit_ssl_mode() -> None:
    # Neon and other hosted Postgres require TLS; psycopg's default 'prefer' would connect
    # but degrade silently to plaintext, which is exactly the failure that never warns.
    settings = Settings(
        _env_file=None,
        postgres_host="ep-example.neon.tech",
        postgres_sslmode="require",
    )

    assert settings.database_url.endswith("?sslmode=require")


def test_database_url_has_no_ssl_mode_by_default() -> None:
    settings = Settings(_env_file=None)

    assert "sslmode" not in settings.database_url
