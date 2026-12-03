"""The Vault sign agents must not put the key passphrase on any command line."""

import os
import pathlib
import re
import shutil
import subprocess

import pytest

TOOLS = pathlib.Path(__file__).resolve().parents[2] / "tools"
AGENTS = ["vault-sign-agent.sh", "vault-rootCA-sign-agent.sh"]
PASSPHRASE = "dummy-passphrase-for-this-test"


def _import_command(agent):
    """The `vault transit import` command of the script, with its continuation lines."""
    lines = (TOOLS / agent).read_text().splitlines()
    start = next(
        i for i, line in enumerate(lines) if line.startswith("vault transit import ")
    )
    end = start
    while lines[end].endswith("\\"):
        end += 1
    return "\n".join(lines[start : end + 1])


@pytest.mark.parametrize("agent", AGENTS)
def test_no_literal_passphrase_argument(agent):
    assert not re.search(r"-pass(in|out)[ =]+\"?pass:", (TOOLS / agent).read_text())


@pytest.mark.skipif(
    not shutil.which("openssl") or not shutil.which("bash"),
    reason="needs openssl and bash",
)
@pytest.mark.parametrize("agent", AGENTS)
def test_import_decrypts_the_key_without_the_passphrase_in_argv(agent, tmp_path):
    openssl = shutil.which("openssl")
    key = tmp_path / "key.pem"
    plain = tmp_path / "plain.pem"
    subprocess.run(
        [
            openssl,
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            str(plain),
        ],
        check=True,
    )
    subprocess.run(
        [
            openssl,
            "pkcs8",
            "-topk8",
            "-v2",
            "aes-256-cbc",
            "-in",
            str(plain),
            "-out",
            str(key),
            "-passout",
            "stdin",
        ],
        input=PASSPHRASE,
        text=True,
        check=True,
    )
    expected = subprocess.run(
        f'"{openssl}" pkcs8 -topk8 -nocrypt -in "{plain}" -outform der | "{openssl}" base64 -A',
        shell=True,
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    # a recording openssl in front of the real one; the vault function stands in for the CLI
    shim = tmp_path / "bin" / "openssl"
    shim.parent.mkdir()
    argv_log = tmp_path / "argv.log"
    shim.write_text(
        f'#!/bin/sh\nprintf \'%s\\n\' "$*" >> "{argv_log}"\nexec "{openssl}" "$@"\n'
    )
    shim.chmod(0o755)
    imported = tmp_path / "imported"
    script = f'vault() {{ cat "${{4#@}}" > "{imported}"; }}\n{_import_command(agent)}\n'
    env = dict(
        os.environ,
        PATH=f"{shim.parent}:{os.environ['PATH']}",
        KEYFILE=str(key),
        KEY_NAME="k",
        KEYPASS=PASSPHRASE,
    )
    subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script], env=env, check=True, timeout=60
    )

    assert imported.read_text() == expected
    assert (
        argv_log.read_text().strip()
    ), "the shim saw no openssl call: the test would prove nothing"
    assert PASSPHRASE not in argv_log.read_text()
