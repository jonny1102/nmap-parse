from conftest import filters

from nmap_parse import helpers


def ips(nmap_output, **kwargs):
    return [host.ip for host in nmap_output.getHosts(filters(**kwargs))]


def test_default_filters_need_up_and_ports(both_scans):
    assert ips(both_scans) == ["10.0.0.5", "10.0.0.10", "2001:db8::1"]


def test_no_filters_returns_everything_sorted(both_scans):
    assert ips(both_scans, onlyAlive=False, mustHavePorts=False) == ["10.0.0.5", "10.0.0.9", "10.0.0.10", "2001:db8::1"]


def test_port_filter_excludes_non_matching_hosts(both_scans):
    # Regression: b7876d3 made every host match regardless of port filter
    assert ips(both_scans, ports=[22]) == ["10.0.0.10", "2001:db8::1"]
    assert ips(both_scans, ports=[80]) == ["10.0.0.5"]
    assert ips(both_scans, ports=[9999]) == []


def test_port_filter_marks_matching_ports(both_scans):
    host = both_scans.getHosts(filters(ports=[443]))[0]
    assert {p.portId: p.matched for p in host.ports} == {80: False, 443: True, 8080: False}


def test_service_filter(both_scans):
    assert ips(both_scans, services=["ssh"]) == ["10.0.0.10", "2001:db8::1"]
    assert ips(both_scans, services=["http", "ssh"]) == ["10.0.0.5", "10.0.0.10", "2001:db8::1"]


def test_port_and_service_filter_must_match_same_port(both_scans):
    assert ips(both_scans, ports=[80], services=["ssh"]) == []


def test_host_filter_ip_and_cidr(both_scans):
    assert ips(both_scans, hosts=helpers.stringToHostFilter("10.0.0.10")) == ["10.0.0.10"]
    assert ips(both_scans, hosts=helpers.stringToHostFilter("10.0.0.0/24")) == ["10.0.0.5", "10.0.0.10"]


def test_host_filter_matches_secondary_ipv6(both_scans):
    assert ips(both_scans, hosts=helpers.stringToHostFilter("fe80::/64")) == ["10.0.0.5"]


def test_host_filter_from_file(both_scans, tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("10.0.0.5\n\n2001:db8::/32\n")
    assert ips(both_scans, hosts=helpers.stringToHostFilter(str(targets))) == ["10.0.0.5", "2001:db8::1"]


def test_have_ports_false_includes_up_hosts_without_ports(both_scans):
    assert "10.0.0.9" not in ips(both_scans, mustHavePorts=False)  # down
    assert "10.0.0.9" in ips(both_scans, mustHavePorts=False, onlyAlive=False)


def test_service_list_respects_host_filter(both_scans):
    services = both_scans.getServices(filters(hosts=helpers.stringToHostFilter("2001:db8::/32")))
    assert [s.name for s in services] == ["ssh"]


def test_alive_hosts_respect_port_filter(both_scans):
    assert both_scans.getAliveHosts(filters(ports=[80])) == ["10.0.0.5"]


def test_sort_ip_list_numeric_ipv4_first():
    assert helpers.sortIpList(["2001:db8::1", "10.0.0.10", "10.0.0.9", "9.9.9.9"]) == ["9.9.9.9", "10.0.0.9", "10.0.0.10", "2001:db8::1"]
