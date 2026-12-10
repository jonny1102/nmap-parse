import io

from nmap_parse import interactive


def make_shell(nmap_output):
    out = io.StringIO()
    shell = interactive.NmapTerminal(nmap_output, stdout=out)
    out.seek(0)
    out.truncate()
    return shell, out


def run(shell, out, *commands):
    for command in commands:
        shell.onecmd_plus_hooks(command)
    return out.getvalue()


def test_list_with_port_filter(both_scans):
    shell, out = make_shell(both_scans)
    output = run(shell, out, "set port_filter 80", "list")
    assert "10.0.0.5" in output
    assert "10.0.0.10" not in output


def test_host_lookup_by_ipv6(both_scans):
    shell, out = make_shell(both_scans)
    output = run(shell, out, "host fe80::5")
    assert "IP: 10.0.0.5" in output
    assert "tcpwrapped" in output


def test_services_with_host_filter(both_scans):
    shell, out = make_shell(both_scans)
    output = run(shell, out, "set host_filter 2001:db8::/32", "services")
    assert "ssh" in output
    assert "http" not in output


def test_ls_is_alias_for_list(both_scans):
    shell, out = make_shell(both_scans)
    assert run(shell, out, "ls") == run(*make_shell(both_scans), "list")
    assert "10.0.0.5" in out.getvalue()
    assert "ls" in shell.hidden_commands


def test_tcpwrapped_setting(all_scans):
    shell, out = make_shell(all_scans)
    assert "10.0.0.20" in run(shell, out, "list")
    out.truncate(0)
    out.seek(0)
    assert "10.0.0.20" not in run(shell, out, "set tcpwrapped hide", "list")
    out.truncate(0)
    out.seek(0)
    run(shell, out, "set tcpwrapped nonsense")
    assert shell.tcpwrapped == "hide"
    run(shell, out, "unset tcpwrapped")
    assert shell.tcpwrapped == "show"


def test_open_filtered_setting_and_markers(both_scans):
    shell, out = make_shell(both_scans)
    output = run(shell, out, "set open_filtered true", "list")
    assert "udp:[161(of)]" in output
    assert "8080(tw)" in output


def test_raw_setting_removes_markers_and_headings(both_scans):
    shell, out = make_shell(both_scans)
    output = run(shell, out, "set raw true", "list")
    assert "(tw)" not in output
    assert "Matched IP list" not in output
    assert "10.0.0.5" in output
