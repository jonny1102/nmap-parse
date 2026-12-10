from conftest import filters

from nmap_parse import helpers, settings


def host_ports(nmap_output, **kwargs):
    return {host.ip: [p.portId for p in host.ports] for host in nmap_output.getHosts(filters(**kwargs))}


def test_tcpwrapped_shown_by_default(all_scans):
    assert host_ports(all_scans)["10.0.0.20"] == [80, 443]


def test_tcpwrapped_hide_drops_tcpwrapped_only_hosts(all_scans):
    result = host_ports(all_scans, tcpwrapped="hide")
    assert "10.0.0.20" not in result
    # 8080 is http-proxy and 161 is confirmed open once scan_c is loaded
    assert result["10.0.0.5"] == [80, 443, 8080, 161]


def test_tcpwrapped_hide_keeps_host_when_have_ports_off(all_scans):
    assert host_ports(all_scans, tcpwrapped="hide", mustHavePorts=False)["10.0.0.20"] == []


def test_tcpwrapped_only(both_scans):
    assert host_ports(both_scans, tcpwrapped="only") == {"10.0.0.5": [8080]}


def test_open_filtered_hidden_by_default(both_scans):
    assert host_ports(both_scans)["10.0.0.5"] == [80, 443, 8080]


def test_open_filtered_included_when_enabled(both_scans):
    assert host_ports(both_scans, includeOpenFiltered=True)["10.0.0.5"] == [80, 443, 8080, 161]


def test_open_filtered_port_filter(both_scans):
    assert host_ports(both_scans, ports=[161]) == {}
    assert host_ports(both_scans, ports=[161], includeOpenFiltered=True) == {"10.0.0.5": [80, 443, 8080, 161]}


def test_markers_in_host_list(both_scans):
    output = helpers.getHostListOutput(both_scans, filters=filters(includeOpenFiltered=True), markPorts=True)
    lines = [entry.text for entry in output.entries if "10.0.0.5" in entry.text]
    assert lines == ["10.0.0.5\ttcp:[80,443,8080(tw)]  udp:[161(of)]  "]


def test_no_markers_in_raw_output(both_scans):
    output = helpers.getHostListOutput(both_scans, filters=filters(includeOpenFiltered=True), markPorts=False)
    assert "(tw)" not in str([e.text for e in output.entries])
    assert "(of)" not in str([e.text for e in output.entries])


def test_markers_default_follow_raw_setting(both_scans):
    settings.printHumanFriendlyText = True
    assert "(tw)" in str([e.text for e in helpers.getHostListOutput(both_scans).entries])
    settings.printHumanFriendlyText = False
    assert "(tw)" not in str([e.text for e in helpers.getHostListOutput(both_scans).entries])


def test_unique_ports_never_marked(both_scans):
    settings.printHumanFriendlyText = True
    output = helpers.getUniquePortsOutput(both_scans.getHostDictionary(filters(includeOpenFiltered=True)),
                                          filters=filters(includeOpenFiltered=True))
    assert "22,80,161,443,8080" in [e.text for e in output.entries]


def test_tcpwrapped_only_hosts(all_scans):
    assert helpers.getTcpwrappedOnlyHosts(all_scans) == ["10.0.0.20"]


def test_services_respect_port_options(both_scans):
    def names(**kwargs):
        return [s.name for s in both_scans.getServices(filters(**kwargs))]

    assert names() == ["http", "https", "ssh", "tcpwrapped"]
    assert names(tcpwrapped="hide") == ["http", "https", "ssh"]
    assert "snmp" in names(includeOpenFiltered=True)


def test_host_details(all_scans):
    text = "\n".join(e.text for e in helpers.getHostDetails(all_scans.Hosts["10.0.0.20"]).entries)
    assert "TCP ports open: 2 (2 tcpwrapped)" in text
    text = "\n".join(e.text for e in helpers.getHostDetails(all_scans.Hosts["10.0.0.10"]).entries)
    assert "OpenSSH 9.6p1 (Ubuntu Linux; protocol 2.0)" in text
