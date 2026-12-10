import os
import subprocess
import sys

import pytest

from nmap_parse import cli, helpers


def run(*args):
    env = {**os.environ, "NO_COLOR": "1"}
    return subprocess.run([sys.executable, "-m", "nmap_parse", *args], capture_output=True, text=True, env=env)


def test_version():
    result = run("--version")
    assert result.returncode == 0
    assert "Nmap Parse Version" in result.stdout


def test_no_files_exits_with_error():
    result = run()
    assert result.returncode == 1
    assert "No Nmap XML files found" in result.stderr


def test_iplist_with_port_filter_raw(scan_a, scan_b):
    result = run("-R", "-l", "-p", "22", scan_a, scan_b)
    assert result.returncode == 0
    assert result.stdout.split() == ["10.0.0.10", "tcp:[22]", "udp:[]", "2001:db8::1", "tcp:[22]", "udp:[]"]
    # Status messages go to stderr, keeping stdout clean for piping
    assert "Successfully loaded 2 files" in result.stderr


def test_directory_input(scan_a):
    from conftest import FIXTURES
    result = run("-R", "-a", str(FIXTURES))
    assert result.stdout.split() == ["10.0.0.5", "10.0.0.10", "10.0.0.20", "2001:db8::1"]


def test_invalid_port_filter(scan_a):
    result = run("-p", "abc", scan_a)
    assert result.returncode == 2
    assert "invalid port filter" in result.stderr


def test_exec_runs_command_per_host(scan_a, scan_b, capsys):
    cli.main(["-R", "-p", "22", "-e", "echo hello", scan_a, scan_b])
    out = capsys.readouterr().out
    assert "hello 10.0.0.10" in out
    assert "hello 2001:db8::1" in out
    assert "b'" not in out


@pytest.mark.parametrize("bad_ip", ["1.2.3.4; echo PWNED", "$(id)", ""])
def test_execute_command_refuses_invalid_ip(bad_ip, capsys):
    helpers.executeCommand("echo hello", bad_ip)
    captured = capsys.readouterr()
    assert "PWNED" not in captured.out
    assert "hello" not in captured.out
    assert "Refusing to run command" in captured.err


def test_tcpwrapped_and_open_filtered_flags(scan_a):
    result = run("-l", "--open-filtered", scan_a)
    assert "tcp:[80,443,8080(tw)]  udp:[161(of)]" in result.stdout
    result = run("-R", "-l", "--tcpwrapped", "hide", scan_a)
    assert "tcp:[80,443]" in result.stdout
    assert run("--tcpwrapped", "bogus", scan_a).returncode == 2


def test_summary_counts_tcpwrapped_only_hosts(scan_c):
    result = run(scan_c)
    assert "Hosts with only tcpwrapped ports: 1" in result.stdout
