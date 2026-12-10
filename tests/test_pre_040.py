import os
import subprocess
import sys

import pytest
from conftest import FIXTURES, filters

from nmap_parse import helpers
from test_interactive import make_shell, run as run_shell


# --- Port filter parsing -------------------------------------------------------

@pytest.mark.parametrize("text, expected", [
    ("22", {22}),
    ("22,80", {22, 80}),
    (" 22 , 80 ,", {22, 80}),
    ("20-23", {20, 21, 22, 23}),
    ("1-3,8080", {1, 2, 3, 8080}),
    ("0-0", {0}),
    ("", set()),
])
def test_parse_port_filter(text, expected):
    assert helpers.parsePortFilter(text) == expected


@pytest.mark.parametrize("text", ["abc", "22,80x", "80-", "-80", "90-80", "65536", "1-70000", "22-80-90"])
def test_parse_port_filter_rejects_invalid(text):
    with pytest.raises(ValueError, match="invalid port filter"):
        helpers.parsePortFilter(text)


def test_format_port_list_collapses_ranges():
    assert helpers.formatPortList({22, 80, 81, 82, 443, 8080, 8081}) == "22,80-82,443,8080-8081"
    assert helpers.formatPortList(helpers.parsePortFilter("1-65535")) == "1-65535"


def test_port_range_filters_hosts(both_scans):
    assert [h.ip for h in both_scans.getHosts(filters(ports=helpers.parsePortFilter("20-79")))] == ["10.0.0.10", "2001:db8::1"]


def run_cli(*args, **env):
    return subprocess.run([sys.executable, "-m", "nmap_parse", *args], capture_output=True, text=True,
                          env={**os.environ, "NO_COLOR": "1", **env})


def test_cli_port_range(scan_a, scan_b):
    result = run_cli("-R", "-l", "-p", "1-79", scan_a, scan_b)
    assert result.stdout.split()[::3] == ["10.0.0.10", "2001:db8::1"]


def test_cli_invalid_port_filter_message(scan_a):
    result = run_cli("-p", "22,80x", scan_a)
    assert result.returncode == 2
    assert "invalid port filter '80x'" in result.stderr


def test_shell_rejects_invalid_port_filter(both_scans):
    shell, out = make_shell(both_scans)
    run_shell(shell, out, "set port_filter 22", "set port_filter 22,80x")
    assert shell.port_filter == "22"  # invalid value rejected, previous value kept
    run_shell(shell, out, "set port_filter 20-79")
    out.truncate(0)
    out.seek(0)
    output = run_shell(shell, out, "list")
    assert "10.0.0.10" in output
    assert "10.0.0.5" not in output


# --- Copy semantics (getHosts no longer deep-copies) --------------------------

def test_get_hosts_does_not_modify_stored_hosts(all_scans):
    stored = all_scans.Hosts["10.0.0.5"]
    before = [(p.portId, p.matched) for p in stored.ports]
    result = all_scans.getHosts(filters(ports=[80], tcpwrapped="hide"))
    copy = next(h for h in result if h.ip == "10.0.0.5")
    assert copy is not stored
    assert any(not p.matched for p in copy.ports)
    assert [(p.portId, p.matched) for p in stored.ports] == before


def test_sorted_ip_cache_updates_on_import(both_scans, scan_c):
    assert "10.0.0.20" not in [h.ip for h in both_scans.getHosts()]
    both_scans.parseNmapXmlFiles([scan_c])
    assert [h.ip for h in both_scans.getHosts()] == ["10.0.0.5", "10.0.0.10", "10.0.0.20", "2001:db8::1"]


# --- Service completion --------------------------------------------------------

def test_service_completion_from_loaded_scans(all_scans):
    shell, _ = make_shell(all_scans)
    assert shell.tryMatchService("ht", "") == ["http", "http-proxy", "https"]
    assert shell.tryMatchService("SS", "http,") == ["http,ssh"]


@pytest.mark.parametrize("text", ["(", "c++", "[", "*"])
def test_service_completion_handles_special_characters(all_scans, text):
    shell, _ = make_shell(all_scans)
    assert shell.tryMatchService(text, "") == []


# --- Output encoding ------------------------------------------------------------

def test_shell_output_redirected_with_legacy_encoding():
    # Simulates Windows redirecting output in a legacy code page, which used to raise UnicodeEncodeError
    result = subprocess.run([sys.executable, "-m", "nmap_parse", "-i", str(FIXTURES)],
                            input=b"set port_filter 80\nhelp\nexit\n", capture_output=True,
                            env={**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "cp1252"})
    stdout = result.stdout.decode("utf-8")
    stderr = result.stderr.decode("utf-8")
    assert "UnicodeEncodeError" not in stdout + stderr
    assert "list" in stdout
