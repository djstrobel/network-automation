"""The cisco_config_backup role's regexes, run with Python's re exactly as Ansible's
regex_replace(multiline=true) and the regex test do, against a config full of fake secrets."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULTS = yaml.safe_load((ROOT / "roles/cisco_config_backup/defaults/main.yml").read_text())
RAW = (ROOT / "tests/fixtures/ios_running_config.txt").read_text()


def clean(text: str) -> str:
    """Same steps, in the same order, as tasks/main.yml."""
    volatile = re.compile("|".join(DEFAULTS["cisco_config_backup_volatile_lines"]))
    text = "\n".join(line for line in text.splitlines() if not volatile.search(line))
    for pattern in DEFAULTS["cisco_config_backup_redact_patterns"]:
        text = re.sub(pattern, r"\1 <REDACTED>", text, flags=re.M)
    return text


def leaks(text: str) -> list[str]:
    pattern = re.compile(DEFAULTS["cisco_config_backup_leak_pattern"])
    return [line for line in text.splitlines() if pattern.search(line)]


def test_every_fake_secret_is_redacted():
    out = clean(RAW)
    left = [line for line in out.splitlines() if "FAKE-" in line]
    assert left == [], left


def test_redacted_config_passes_the_leak_check():
    assert leaks(clean(RAW)) == []


def test_leak_check_catches_the_raw_config():
    found = leaks(RAW)
    assert any("enable secret 9 FAKE" in line for line in found)
    assert any("snmp-server community FAKE" in line for line in found)


@pytest.mark.parametrize(
    "line",
    [
        "enable secret 9 <REDACTED>",  # the false positive the old shell grep produced
        "username admin privilege 15 secret 5 <REDACTED>",
        " key 1",
        "key chain OSPF-KEYS",
        "crypto key generate rsa modulus 2048",
        "service password-encryption",
        "password encryption aes",
        " rsakeypair TP-self-signed-1",
        " security wpa akm psk",
    ],
)
def test_leak_check_ignores_safe_lines(line):
    assert leaks(line) == []


@pytest.mark.parametrize(
    "line",
    [
        "service password-encryption",
        "no service password-recovery",
        "key chain OSPF-KEYS",
        " key 1",
        "crypto key generate rsa modulus 2048",
        " rsakeypair TP-self-signed-1",
        "password encryption aes",
        " security wpa akm psk",
        "ip ssh pubkey-chain",
        "ntp server 192.0.2.123",
    ],
)
def test_structure_is_kept(line):
    assert line in clean(RAW).splitlines()


def test_volatile_lines_are_dropped():
    out = clean(RAW)
    for gone in ("Building configuration", "Current configuration", "Last configuration change", "ntp clock-period"):
        assert gone not in out


def test_redaction_is_idempotent():
    once = clean(RAW)
    assert clean(once) == once
