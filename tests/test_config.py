"""rove.config 与 `rove config check` 的离线单元测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from rove.cli import main
from rove.config import ConfigError, DEFAULT_BASE_URL, DEFAULT_MAX_STEPS, load_config, mask_secret, parse_env_file

_CONFIG_KEYS = (
    "ROVE_BASE_URL",
    "ROVE_MODEL",
    "ROVE_API_KEY",
    "ROVE_MAX_STEPS",
    "ROVE_TRACE_DIR",
    "ROVE_WORKSPACE",
    "ROVE_DB_PATH",
)


def _clear_rove_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _CONFIG_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_defaults_when_only_required_present(tmp_path: Path) -> None:
    config = load_config(
        env={"ROVE_MODEL": "test-model", "ROVE_API_KEY": "sk-1234567890abcdef"},
        cwd=tmp_path,
    )
    assert config.base_url == DEFAULT_BASE_URL
    assert config.model == "test-model"
    assert config.api_key == "sk-1234567890abcdef"
    assert config.max_steps == DEFAULT_MAX_STEPS
    assert config.trace_dir == (tmp_path / ".rove" / "traces").resolve()
    assert config.workspace == tmp_path.resolve()
    assert config.db_path == (tmp_path / ".rove" / "rove.db").resolve()


def test_process_env_overrides_dotenv(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "ROVE_BASE_URL=https://dotenv.example/v1",
                "ROVE_MODEL=dotenv-model",
                "ROVE_API_KEY=dotenv-secret-key",
                "ROVE_MAX_STEPS=4",
                "ROVE_TRACE_DIR=./dotenv-traces",
                "ROVE_WORKSPACE=./dotenv-ws",
                "ROVE_DB_PATH=./dotenv.db",
            ]
        ),
        encoding="utf-8",
    )
    config = load_config(
        env={
            "ROVE_BASE_URL": "https://env.example/v1",
            "ROVE_MODEL": "env-model",
            "ROVE_API_KEY": "env-secret-key-99",
            "ROVE_MAX_STEPS": "12",
            "ROVE_TRACE_DIR": "./env-traces",
            "ROVE_WORKSPACE": "./env-ws",
            "ROVE_DB_PATH": "./env.db",
        },
        cwd=tmp_path,
    )
    assert config.base_url == "https://env.example/v1"
    assert config.model == "env-model"
    assert config.api_key == "env-secret-key-99"
    assert config.max_steps == 12
    assert config.trace_dir == (tmp_path / "env-traces").resolve()
    assert config.workspace == (tmp_path / "env-ws").resolve()
    assert config.db_path == (tmp_path / "env.db").resolve()


def test_empty_process_env_overrides_dotenv_and_fails(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "ROVE_MODEL=dotenv-model\nROVE_API_KEY=sk-dotenv-secret\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="ROVE_MODEL"):
        load_config(env={"ROVE_MODEL": ""}, cwd=tmp_path)


def test_parse_env_file_comments_blanks_and_quotes(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\ufeff"
        "# Full line comment\n"
        "\n"
        "   # Indented comment\n"
        "ROVE_MODEL = my-model   # inline comment\n"
        'ROVE_API_KEY="sk-abc#def" # comment after double quotes\n'
        "SINGLE_QUOTED='value # literal \\n kept'\n"
        'ESCAPED="line1\\nline2\\\\path\\"end"\n'
        'WIN_PATH="C:\\Users\\alice\\work"\n'
        "PLAIN_HASH=abc#123\n"
        "COMMENT_ONLY=# ignored\n"
        "EMPTY_DOUBLE=\"\"\n"
        "EMPTY_SINGLE=''\n",
        encoding="utf-8",
    )
    parsed = parse_env_file(env_file)
    assert parsed == {
        "ROVE_MODEL": "my-model",
        "ROVE_API_KEY": "sk-abc#def",
        "SINGLE_QUOTED": "value # literal \\n kept",
        "ESCAPED": 'line1\nline2\\path"end',
        "WIN_PATH": r"C:\Users\alice\work",
        "PLAIN_HASH": "abc#123",
        "COMMENT_ONLY": "",
        "EMPTY_DOUBLE": "",
        "EMPTY_SINGLE": "",
    }


def test_parse_env_file_missing_returns_empty(tmp_path: Path) -> None:
    assert parse_env_file(tmp_path / ".env") == {}


@pytest.mark.parametrize(
    ("content", "forbidden_secret"),
    [
        ('ROVE_API_KEY="sk-super-secret-unclosed', "sk-super-secret-unclosed"),
        ('ROVE_API_KEY="sk-super-secret-mismatch\'', "sk-super-secret-mismatch"),
        ('ROVE_API_KEY="sk-super-secret-trail" garbage', "sk-super-secret-trail"),
        ("ROVE_API_KEY_sk_super_secret_no_eq", "ROVE_API_KEY_sk_super_secret_no_eq"),
        ("123BAD=sk-super-secret-badkey", "sk-super-secret-badkey"),
    ],
)
def test_parse_env_file_errors_do_not_leak_secret(
    tmp_path: Path, content: str, forbidden_secret: str
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError) as exc_info:
        parse_env_file(env_file)
    assert forbidden_secret not in str(exc_info.value)


def test_missing_required_fields_reported(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as exc_info:
        load_config(env={}, cwd=tmp_path)
    msg = str(exc_info.value)
    assert "ROVE_MODEL" in msg
    assert "ROVE_API_KEY" in msg


@pytest.mark.parametrize("bad_value", ["", "   "])
def test_whitespace_required_fields_rejected(tmp_path: Path, bad_value: str) -> None:
    with pytest.raises(ConfigError) as exc_info:
        load_config(
            env={"ROVE_MODEL": bad_value, "ROVE_API_KEY": bad_value},
            cwd=tmp_path,
        )
    msg = str(exc_info.value)
    assert "ROVE_MODEL" in msg
    assert "ROVE_API_KEY" in msg


@pytest.mark.parametrize(
    "bad_steps",
    ["0", "-1", "-42", "1.5", "abc", "", "   ", "1_0", "true", "²", "+5"],
)
def test_invalid_max_steps_rejected(tmp_path: Path, bad_steps: str) -> None:
    with pytest.raises(ConfigError, match="ROVE_MAX_STEPS"):
        load_config(
            env={
                "ROVE_MODEL": "m",
                "ROVE_API_KEY": "sk-1234567890",
                "ROVE_MAX_STEPS": bad_steps,
            },
            cwd=tmp_path,
        )


@pytest.mark.parametrize("good_steps,expected", [("1", 1), (" 15 ", 15)])
def test_valid_max_steps_accepted(tmp_path: Path, good_steps: str, expected: int) -> None:
    config = load_config(
        env={
            "ROVE_MODEL": "m",
            "ROVE_API_KEY": "sk-1234567890",
            "ROVE_MAX_STEPS": good_steps,
        },
        cwd=tmp_path,
    )
    assert config.max_steps == expected


@pytest.mark.parametrize(
    "bad_url",
    ["", "   ", "ftp://example.com/v1", "not-a-url", "https://example.com /v1"],
)
def test_invalid_base_url_rejected(tmp_path: Path, bad_url: str) -> None:
    with pytest.raises(ConfigError, match="ROVE_BASE_URL"):
        load_config(
            env={"ROVE_BASE_URL": bad_url, "ROVE_MODEL": "m", "ROVE_API_KEY": "k"},
            cwd=tmp_path,
        )


def test_empty_paths_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as exc_info:
        load_config(
            env={
                "ROVE_MODEL": "m",
                "ROVE_API_KEY": "k",
                "ROVE_TRACE_DIR": "  ",
                "ROVE_WORKSPACE": "",
                "ROVE_DB_PATH": " ",
            },
            cwd=tmp_path,
        )
    msg = str(exc_info.value)
    assert "ROVE_TRACE_DIR" in msg
    assert "ROVE_WORKSPACE" in msg
    assert "ROVE_DB_PATH" in msg


@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("", "****"),
        ("a", "****"),
        ("1234567", "****"),
        ("12345678", "****"),
        ("123456789", "1234****6789"),
        ("sk-1234567890abcdef", "sk-1****cdef"),
    ],
)
def test_mask_secret_boundaries(secret: str, expected: str) -> None:
    assert mask_secret(secret) == expected


def test_config_repr_and_display_do_not_leak_secret(tmp_path: Path) -> None:
    secret = "sk-very-secret-token-9876"
    config = load_config(
        env={"ROVE_MODEL": "test-model", "ROVE_API_KEY": secret},
        cwd=tmp_path,
    )
    assert secret not in repr(config)
    assert secret not in str(config)
    assert secret not in config.format_masked()
    assert config.masked_dict()["ROVE_API_KEY"] == "sk-v****9876"


def test_cli_config_check_success_masks_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear_rove_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    secret = "sk-cli-secret-abcdef1234"
    (tmp_path / ".env").write_text(
        f'ROVE_MODEL="demo-model"\nROVE_API_KEY="{secret}"\nROVE_MAX_STEPS=6\n',
        encoding="utf-8",
    )

    exit_code = main(["config", "check"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    assert secret not in captured.out
    assert "ROVE_API_KEY=sk-c****1234" in captured.out
    assert "ROVE_MODEL=demo-model" in captured.out
    assert "ROVE_MAX_STEPS=6" in captured.out
    assert f"ROVE_DB_PATH={(tmp_path / '.rove' / 'rove.db').resolve()}" in captured.out


def test_cli_config_check_failure_returns_nonzero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _clear_rove_env(monkeypatch)
    monkeypatch.chdir(tmp_path)
    secret = "sk-cli-fail-secret-9999"
    monkeypatch.setenv("ROVE_API_KEY", secret)
    monkeypatch.setenv("ROVE_MAX_STEPS", "0")

    exit_code = main(["config", "check"])
    captured = capsys.readouterr()

    assert exit_code != 0
    assert "ROVE_MODEL" in captured.err
    assert "ROVE_MAX_STEPS" in captured.err
    assert secret not in captured.out
    assert secret not in captured.err
