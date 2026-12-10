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
