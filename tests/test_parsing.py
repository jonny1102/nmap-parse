from nmap_parse import nmap


def test_loads_all_hosts(both_scans):
    assert set(both_scans.Hosts) == {"10.0.0.5", "10.0.0.9", "10.0.0.10", "2001:db8::1"}
    assert len(both_scans.FilesImported) == 2
    assert both_scans.FilesFailedToImport == []


def test_dual_stack_host_keyed_by_ipv4(both_scans):
    host = both_scans.Hosts["10.0.0.5"]
    assert host.ipv6 == "fe80::5"
    assert host.mac == "00:11:22:33:44:55"
    assert host.hostname == "web.example.local"
    assert "fe80::5" not in both_scans.Hosts


def test_find_host_by_secondary_address(both_scans):
    assert both_scans.findHost("fe80::5") is both_scans.Hosts["10.0.0.5"]
    assert both_scans.findHost("10.0.0.5") is both_scans.Hosts["10.0.0.5"]
    assert both_scans.findHost("192.0.2.1") is None
    assert both_scans.findHost("not-an-ip") is None


def test_up_in_any_file_means_up(scan_a, scan_b):
    # 10.0.0.10 is up in scan_a and down in scan_b; load order must not matter
    for files in ([scan_a, scan_b], [scan_b, scan_a]):
        assert nmap.NmapOutput(files).Hosts["10.0.0.10"].alive


def test_down_host_stays_down(both_scans):
    assert not both_scans.Hosts["10.0.0.9"].alive


def test_open_and_open_filtered_ports_recorded(both_scans):
    ports = [(p.protocol, p.portId, p.service, p.state) for p in both_scans.Hosts["10.0.0.5"].ports]
    assert ports == [
        ("tcp", 80, "http", "open"),
        ("tcp", 443, "https", "open"),
        ("tcp", 8080, "tcpwrapped", "open"),
        ("udp", 161, "snmp", "open|filtered"),
    ]


def test_closed_ports_ignored(all_scans):
    assert [p.portId for p in all_scans.Hosts["10.0.0.20"].ports] == [80, 443]


def test_product_and_version_recorded(all_scans):
    ssh = all_scans.Hosts["10.0.0.10"].ports[0]
    assert ssh.getVersionString() == "OpenSSH 9.6p1 (Ubuntu Linux; protocol 2.0)"


def test_real_service_replaces_tcpwrapped(all_scans):
    # 8080 is tcpwrapped in scan_a but identified as a Squid proxy in scan_c
    port = next(p for p in all_scans.Hosts["10.0.0.5"].ports if p.portId == 8080)
    assert (port.service, port.getVersionString()) == ("http-proxy", "Squid http proxy 6.10")


def test_tcpwrapped_does_not_replace_real_service(scan_a, scan_c):
    port = next(p for p in nmap.NmapOutput([scan_c, scan_a]).Hosts["10.0.0.5"].ports if p.portId == 8080)
    assert port.service == "http-proxy"


def test_open_beats_open_filtered(all_scans):
    # udp/161 is open|filtered in scan_a and open in scan_c
    port = next(p for p in all_scans.Hosts["10.0.0.5"].ports if p.portId == 161)
    assert port.state == "open"


def test_invalid_addresses_are_skipped(capsys):
    from conftest import FIXTURES
    output = nmap.NmapOutput([str(FIXTURES / "invalid_addresses.xml")])
    assert output.Hosts == {}
    assert "without a valid IPv4 or IPv6 address" in capsys.readouterr().err


def test_unparseable_file_recorded_as_failed(tmp_path):
    broken = tmp_path / "broken.xml"
    broken.write_text("this is not xml <")
    output = nmap.NmapOutput([str(broken)])
    assert output.FilesFailedToImport == [str(broken)]


def test_combine_round_trip(both_scans, tmp_path):
    combined = tmp_path / "combined.xml"
    both_scans.generateNmapParseXml(str(combined))
    reloaded = nmap.NmapOutput([str(combined)])
    assert set(reloaded.Hosts) == set(both_scans.Hosts)
    host = reloaded.Hosts["10.0.0.5"]
    assert (host.ipv6, host.mac, host.hostname, host.alive) == ("fe80::5", "00:11:22:33:44:55", "web.example.local", True)
    assert reloaded.Hosts["2001:db8::1"].getUniquePortIds("tcp") == [22]
    assert 'addr="2001:db8::1" addrtype="ipv6"' in combined.read_text()


def test_combine_keeps_state_and_versions(all_scans, tmp_path):
    combined = tmp_path / "combined.xml"
    all_scans.generateNmapParseXml(str(combined))
    reloaded = nmap.NmapOutput([str(combined)])
    for ip, host in all_scans.Hosts.items():
        before = [(p.protocol, p.portId, p.state, p.service, p.getVersionString()) for p in host.ports]
        after = [(p.protocol, p.portId, p.state, p.service, p.getVersionString()) for p in reloaded.Hosts[ip].ports]
        assert before == after
