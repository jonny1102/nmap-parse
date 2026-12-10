import os
import sys
import ipaddress

import xml.etree.ElementTree as ET

from nmap_parse import constants
from nmap_parse import helpers

def validateAddress(addr):
    '''Returns the normalised IP address, or None if missing/invalid'''
    if not addr:
        return None
    try:
        return str(ipaddress.ip_address(addr))
    except ValueError:
        return None

def getAddressType(ip):
    return 'ipv6' if ipaddress.ip_address(ip).version == 6 else 'ipv4'

class NmapOutput():
    def __init__(self, xmlFiles):
        self.FilesFailedToImport = []
        self.FilesImported = []
        self.Hosts = {}
        self._sortedIps = None # Cached sorted host keys, reset when hosts are added
        # Import xml files
        self.parseNmapXmlFiles(xmlFiles)

    def parseNmapXmlFiles(self, nmapXmlFilenames):
        count = 0
        colourSupport = helpers.supportsColour()
        # Loop through all nmap xml files
        iMaxStatusLen = 0
        for nmapXmlFilename in nmapXmlFilenames:
            nmapXmlFilename = os.path.abspath(os.path.expanduser(nmapXmlFilename))
            count += 1
            # Output stats
            if(nmapXmlFilename in self.FilesImported):
                helpers.hprint("Skipping previously imported file: " + nmapXmlFilename)
                continue
            sStatus = "Loading [%s of %s] %s" % (str(count),str(len(nmapXmlFilenames)),nmapXmlFilename)
            if(colourSupport):
                sStatus = "\033[1;30m" + sStatus + "\033[1;m"
            # Pad short lines to overwrite previous text
            if(len(sStatus) < iMaxStatusLen):
                sStatus += " " * (iMaxStatusLen - len(sStatus))
            else:
                iMaxStatusLen = len(sStatus)
            if(count < len(nmapXmlFilenames)):
                helpers.hprint(sStatus, end='\r')
            else:
                helpers.hprint(sStatus)

            # Try to parse xml and record any failures
            try:
                nmap_xml = ET.parse(nmapXmlFilename)
            except (ET.ParseError, OSError):
                self.FilesFailedToImport.append(nmapXmlFilename)
                continue
            # Record that file successfully loaded
            self.FilesImported.append(nmapXmlFilename)
            # Find all hosts within xml file
            for xHost in nmap_xml.iter('host'):
                # Read the host's direct children in one pass (much faster than repeated XPath lookups)
                addresses = {}
                hostState = None
                for xChild in xHost:
                    if xChild.tag == 'address':
                        addresses.setdefault(xChild.get('addrtype'), xChild.get('addr'))
                    elif xChild.tag == 'status':
                        hostState = xChild.get('state')

                # Get IP addresses (IPv4 preferred as the host key, IPv6 kept as secondary)
                ipv4 = validateAddress(addresses.get('ipv4'))
                ipv6 = validateAddress(addresses.get('ipv6'))
                ip = ipv4 if ipv4 is not None else ipv6
                if(ip is None):
                    print("Host found without a valid IPv4 or IPv6 address in " + nmapXmlFilename + ", skipping host", file=sys.stderr)
                    continue
                # Add host to dictionary
                if ip not in self.Hosts:
                    self.Hosts[ip] = NmapHost(ip)
                    self._sortedIps = None
                curHost = self.Hosts[ip]
                if(ipv4 is not None and ipv6 is not None):
                    curHost.ipv6 = ipv6
                if(addresses.get('mac')):
                    curHost.mac = addresses['mac']
                # Record what files host was found in
                if(nmapXmlFilename not in curHost.filesWithHost):
                    curHost.filesWithHost.append(nmapXmlFilename)

                # Attempt to get hostname
                # hostname will be in nmap xml if PTR (reverse lookup) record present
                if(curHost.hostname == '' or curHost.hostname == ip):
                    xHostname = next(xHost.iter('hostname'), None)
                    curHost.hostname = xHostname.get('name', ip) if xHostname is not None else ip

                # Store host up status (a host is up if it was up in any file)
                if(hostState == 'up'):
                    curHost.alive = True

                # Parse ports (open and open|filtered; the latter are hidden unless requested)
                for xPort in xHost.iter('port'):
                    state = None
                    xService = None
                    for xChild in xPort:
                        if xChild.tag == 'state':
                            state = xChild.get('state')
                        elif xChild.tag == 'service':
                            xService = xChild
                    if state not in constants.PORT_STATES:
                        continue
                    if xService is None:
                        xService = ET.Element('service')
                    curHost.addPort(xPort.get('protocol'), int(xPort.get('portid')), xService.get('name', ''),
                                    state=state, product=xService.get('product', ''), version=xService.get('version', ''),
                                    extraInfo=xService.get('extrainfo', ''))

    def findHost(self, address):
        '''Returns the host with the given IP address (primary or secondary), or None'''
        try:
            address = str(ipaddress.ip_address(address.strip()))
        except ValueError:
            return None
        if address in self.Hosts:
            return self.Hosts[address]
        for host in self.Hosts.values():
            if host.ipv6 == address:
                return host
        return None

    def getHostDictionary(self, filters=None):
        hostDict = {}
        for host in self.getHosts(filters):
            hostDict[host.ip] = host
        return hostDict

    def getHosts(self, filters=None):
        '''Returns an array of hosts that match filters'''
        if filters is None:
            filters = NmapFilters()

        if self._sortedIps is None:
            self._sortedIps = helpers.sortIpList(self.Hosts)

        matchedHosts = []
        for ip in self._sortedIps:
            original = self.Hosts[ip]
            if ((not original.alive) and filters.onlyAlive) or not filters.checkHost(original.getAddresses()):
                continue

            # Work on a copy so per-query 'matched' flags and hidden ports don't affect stored data.
            # Ports hidden by the open|filtered and tcpwrapped options are left out of the copy.
            host = original.copyWithPorts([port for port in original.ports if filters.isPortVisible(port)])

            if filters.mustHavePorts and len(host.ports) == 0:
                continue

            # Mark each port as matched/unmatched against the port and service filters
            anyPortMatched = False
            for port in host.ports:
                port.matched = not (
                    (filters.portFilterSet() and port.portId not in filters.ports) or
                    (filters.serviceFilterSet() and port.service not in filters.services)
                )
                if port.matched:
                    anyPortMatched = True

            # If a port or service filter is set, the host needs at least one matching port
            if (filters.portFilterSet() or filters.serviceFilterSet()) and not anyPortMatched:
                continue

            matchedHosts.append(host)
        return matchedHosts

    def getAliveHosts(self, filters=None):
        return [host.ip for host in self.getHosts(filters) if host.alive]

    def getServices(self, filters=None):
        '''Returns services (sorted by name) found on the ports matching filters'''
        services = {}
        serviceHosts = {} # (service name, ip) -> host entry within that service
        for host in self.getHosts(filters):
            for port in host.ports:
                if not port.matched:
                    continue
                service = services.get(port.service)
                if service is None:
                    service = services[port.service] = NmapService(port.service)
                if port.portId not in service.ports:
                    service.ports.append(port.portId)
                serviceHost = serviceHosts.get((port.service, host.ip))
                if serviceHost is None:
                    serviceHost = serviceHosts[(port.service, host.ip)] = NmapHost(host.ip)
                    service.hosts.append(serviceHost)
                if port.portId not in serviceHost.ports:
                    serviceHost.ports.append(port.portId)
        return [services[name] for name in sorted(services)]

    def generateNmapParseXml(self, filename):
        # create the file structure
        xNmapParse = ET.Element('nmapparse')
        for ip in self.Hosts:
            curHost = self.Hosts[ip]
            # Create host element
            xHost = ET.SubElement(xNmapParse, "host")
            # Create status element
            xStatus = ET.SubElement(xHost, "status")
            xStatus.set("state", "up" if curHost.alive else "down")
            # Create address elements
            for addr, addrType in [(curHost.ip, getAddressType(curHost.ip)), (curHost.ipv6, 'ipv6'), (curHost.mac, 'mac')]:
                if addr:
                    xAddress = ET.SubElement(xHost, "address")
                    xAddress.set("addr", addr)
                    xAddress.set("addrtype", addrType)
            # Create hostname element
            xHostnames = ET.SubElement(xHost, "hostnames")
            if(curHost.hostname and curHost.hostname != ip):
                xHostname = ET.SubElement(xHostnames, "hostname")
                xHostname.set("name", curHost.hostname)
            # Create ports element
            xPorts = ET.SubElement(xHost, "ports")
            for port in curHost.ports:
                xPort = ET.SubElement(xPorts, "port")
                xPort.set("portid", str(port.portId))
                xPort.set("protocol", port.protocol)
                xState = ET.SubElement(xPort, "state")
                xState.set("state", port.state)
                xService = ET.SubElement(xPort, "service")
                xService.set("name", port.service)
                for attr, value in [("product", port.product), ("version", port.version), ("extrainfo", port.extraInfo)]:
                    if value:
                        xService.set(attr, value)

        # create a new XML file with the results
        try:
            xTree = ET.ElementTree(xNmapParse)
            ET.indent(xTree)
            xTree.write(filename, encoding="utf-8", xml_declaration=True)
            helpers.sprint("Combined file saved to: " + filename)
        except Exception as ex:
            helpers.eprint("Failed to combine files")
            helpers.eprint(str(ex))

    def getHostsByFile(self, filters=None):
        '''Returns a dictionary with filenames as ID's and an array of hosts'''
        fileHostDict = {}
        for host in self.getHosts(filters=filters):
            for file in host.filesWithHost:
                if file not in fileHostDict:
                    fileHostDict[file] = []
                fileHostDict[file].append(host)
        return fileHostDict

    def getHostsWithinFile(self, file, filters=None):
        if(filters is None):
            filters = NmapFilters()
        return [host for host in self.getHosts(filters=filters) if file in host.filesWithHost]

    def getUniquePortIds(self, protocol=constants.PORT_OPT_COMBINED, filters=None, hosts=None):
        allPorts = set()
        if(hosts is None):
            hosts = self.getHosts(filters)
        if(filters is None):
            filters = NmapFilters()
        for host in hosts:
            if protocol == constants.PORT_OPT_TCP:
                allPorts = allPorts.union(host.getUniquePortIds(constants.PORT_OPT_TCP, port_filter=filters.ports, service_filter=filters.services))
            elif protocol == constants.PORT_OPT_UDP:
                allPorts = allPorts.union(host.getUniquePortIds(constants.PORT_OPT_UDP, port_filter=filters.ports, service_filter=filters.services))
            else:
                allPorts = allPorts.union(host.getUniquePortIds(constants.PORT_OPT_TCP, port_filter=filters.ports, service_filter=filters.services))
                allPorts = allPorts.union(host.getUniquePortIds(constants.PORT_OPT_UDP, port_filter=filters.ports, service_filter=filters.services))
        return sorted(allPorts)


class NmapService():
    def __init__(self, name):
        self.name = name
        self.hosts = []
        self.ports = []

class NmapHost():
    def __init__(self, ip):
        self.ip = ip
        self.ipv6 = None # Secondary IPv6 address, only set when the host is keyed by its IPv4 address
        self.mac = None
        self.hostname = ''
        self.alive = False
        self.ports = []
        self.matched = True # Used for filtering
        self.filesWithHost = [] # List of nmap files host was found in

    def copyWithPorts(self, ports):
        '''Returns a shallow copy of this host holding copies of the given ports'''
        host = NmapHost.__new__(NmapHost)
        host.__dict__.update(self.__dict__)
        host.ports = [port.copy() for port in ports]
        return host

    def getAddresses(self):
        '''Returns all IP addresses for this host'''
        return [self.ip] + ([self.ipv6] if self.ipv6 else [])

    def getState(self):
        state = "up"
        if not self.alive:
            state = "down"
        return state

    def addPort(self, protocol, portId, service, state=constants.PORT_STATE_OPEN, product='', version='', extraInfo=''):
        for port in self.ports:
            if port.portId == portId and port.protocol == protocol:
                # Port seen in another file: a confirmed open state wins over open|filtered
                if state == constants.PORT_STATE_OPEN:
                    port.state = state
                # Prefer a real service name over a blank or tcpwrapped one
                if service and (not port.service.strip() or port.service == constants.SERVICE_TCPWRAPPED):
                    port.service = service
                    port.product, port.version, port.extraInfo = product, version, extraInfo
                elif service == port.service and not (port.product or port.version):
                    port.product, port.version, port.extraInfo = product, version, extraInfo
                return
        # Add port if function hasn't already exited
        self.ports.append(NmapPort(protocol, portId, service, state, product, version, extraInfo))

    def getUniquePortIds(self,protocol='',port_filter=[], service_filter=[]):
        allPortIds = []
        for port in self.ports:
            if(len(port_filter) > 0 and port.portId not in port_filter):
                continue
            if(len(service_filter) > 0 and port.service not in service_filter):
                continue
            if len(protocol) == 0 or port.protocol == protocol:
                allPortIds.append(port.portId)

        uniquePortIds = set(allPortIds)
        return sorted(uniquePortIds)

    def getHostname(self):
        if self.hostname == self.ip:
            return ''
        return self.hostname

class NmapPort():
    def __init__(self, protocol, port, service, state=constants.PORT_STATE_OPEN, product='', version='', extraInfo=''):
        self.protocol = protocol
        self.portId = port
        self.service = service
        self.state = state # 'open' or 'open|filtered'
        self.product = product
        self.version = version
        self.extraInfo = extraInfo
        self.matched = True # Used for filtering

    def copy(self):
        port = NmapPort.__new__(NmapPort)
        port.__dict__.update(self.__dict__)
        return port

    def isTcpwrapped(self):
        return self.service == constants.SERVICE_TCPWRAPPED

    def isOpenFiltered(self):
        return self.state == constants.PORT_STATE_OPEN_FILTERED

    def getVersionString(self):
        '''Returns product, version and extra info as a single string, e.g. "nginx 1.24 (Ubuntu)"'''
        text = ' '.join(part for part in [self.product, self.version] if part)
        if self.extraInfo:
            text = (text + ' (%s)' % self.extraInfo).strip()
        return text

class NmapFilters():
    def __init__(self, defaultBool=True):
        self.hosts = []
        self.ports = []
        self.services = []
        self.mustHavePorts = defaultBool
        self.onlyAlive = defaultBool
        self.tcpwrapped = constants.TCPWRAPPED_SHOW # show / hide / only
        self.includeOpenFiltered = False

    def isPortVisible(self, port):
        '''Returns False if the port is hidden by the open|filtered or tcpwrapped options'''
        if port.isOpenFiltered() and not self.includeOpenFiltered:
            return False
        if self.tcpwrapped == constants.TCPWRAPPED_HIDE and port.isTcpwrapped():
            return False
        if self.tcpwrapped == constants.TCPWRAPPED_ONLY and not port.isTcpwrapped():
            return False
        return True

    def areFiltersSet(self):
        return self.hostFilterSet() or self.portFilterSet() or self.serviceFilterSet() or self.onlyAlive or self.mustHavePorts

    def hostFilterSet(self):
        return len(self.hosts) > 0

    def portFilterSet(self):
        return len(self.ports) > 0

    def serviceFilterSet(self):
        return len(self.services) > 0

    def checkHost(self, addresses):
        '''Returns True if any of the given addresses (a single IP string or list of IPs) matches the host filter'''
        # Always return true if no filter is set
        if not self.hostFilterSet():
            return True

        if isinstance(addresses, str):
            addresses = [addresses]

        for ip in addresses:
            ipAddr = ipaddress.ip_address(ip)
            for filter in self.hosts:
                if ipAddr in filter.network:
                    return True
        return False

class NmapHostFilter():
    def __init__(self, filter, isIp):
        self.filter = filter
        self.isIp = isIp
        self.isNetwork = not isIp
        # A single IP is treated as a /32 (or /128) network so matching is one check
        self.network = ipaddress.ip_network(filter, strict=False)
