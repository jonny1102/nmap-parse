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


def test_only_open_ports_recorded(both_scans):
    ports = [(p.protocol, p.portId, p.service) for p in both_scans.Hosts["10.0.0.5"].ports]
    assert ports == [("tcp", 80, "http"), ("tcp", 443, "https"), ("tcp", 8080, "tcpwrapped")]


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
