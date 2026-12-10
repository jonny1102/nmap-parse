import os
import sys
import copy
import ipaddress

import xml.etree.ElementTree as ET

from nmap_parse import constants
from nmap_parse import helpers

def getValidAddress(xHost, addrType):
    '''Returns the normalised address of the given type for a host element, or None if missing/invalid'''
    xAddress = xHost.find("address[@addrtype='%s']" % addrType)
    if xAddress is None:
        return None
    try:
        return str(ipaddress.ip_address(xAddress.get('addr', '')))
    except ValueError:
        return None

def getAddressType(ip):
    return 'ipv6' if ipaddress.ip_address(ip).version == 6 else 'ipv4'

class NmapOutput():
    def __init__(self, xmlFiles):
        self.FilesFailedToImport = []
        self.FilesImported = []
        self.Hosts = {}
        self.Services = []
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
            for xHost in nmap_xml.findall('.//host'):
                # Get IP addresses (IPv4 preferred as the host key, IPv6 kept as secondary)
                ipv4 = getValidAddress(xHost, 'ipv4')
                ipv6 = getValidAddress(xHost, 'ipv6')
                ip = ipv4 if ipv4 is not None else ipv6
                if(ip is None):
                    print("Host found without a valid IPv4 or IPv6 address in " + nmapXmlFilename + ", skipping host", file=sys.stderr)
                    continue
                # Add host to dictionary
                if ip not in self.Hosts:
                    self.Hosts[ip] = NmapHost(ip)
                curHost = self.Hosts[ip]
                if(ipv4 is not None and ipv6 is not None):
                    curHost.ipv6 = ipv6
                macElement = xHost.find("address[@addrtype='mac']")
                if(macElement is not None and macElement.get('addr')):
                    curHost.mac = macElement.get('addr')
                # Record what files host was found in
                if(nmapXmlFilename not in curHost.filesWithHost):
                    curHost.filesWithHost.append(nmapXmlFilename)

                # Attempt to get hostname
                # hostname will be in nmap xml if PTR (reverse lookup) record present
                if(curHost.hostname == '' or curHost.hostname == ip):
                    xHostname = xHost.find('.//hostname')
                    curHost.hostname = xHostname.get('name', ip) if xHostname is not None else ip

                # Store host up status (a host is up if it was up in any file)
                xStatus = xHost.find("status")
                if(xStatus is not None and xStatus.get('state') == 'up'):
                    curHost.alive = True

                # Parse ports
                for xPort in xHost.findall('.//port'):
                    # Only parse open ports
                    if xPort.find('.//state').get('state') == 'open':
                        curPortId = int(xPort.get('portid'))
                        curProtocol = xPort.get('protocol')
                        curService = ''
                        if(None is not xPort.find('.//service')):
                            curService = xPort.find('.//service').get('name')
                        # Store port details
                        curHost.addPort(curProtocol, curPortId, curService)
                        # Store service details in global variable
                        self.addService(curService, ip, curPortId)

    # Ger or create new service with host/ip/port details
    def addService(self, svcName, ip, port):
        curService = self.getService(svcName)
        curServiceHost = self.getServiceHost(curService, ip)
        if port not in curServiceHost.ports:
            curServiceHost.ports.append(port)
        if port not in curService.ports:
            curService.ports.append(port)

    # Get service host or create if necessary
    def getServiceHost(self, service, ip):
        for host in service.hosts:
            if host.ip == ip:
                return host

        newServiceHost = NmapHost(ip)
        service.hosts.append(newServiceHost)
        return newServiceHost

    # Get service or create if necessary
    def getService(self, svcName):
        for service in self.Services:
            if service.name == svcName:
                return service

        newService = NmapService(svcName)
        self.Services.append(newService)
        return newService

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

        matchedHosts = []
        hostIps = helpers.sortIpList(self.Hosts)
        for ip in hostIps:
            host = copy.deepcopy(self.Hosts[ip])
            if ((not host.alive) and filters.onlyAlive) or not filters.checkHost(host.getAddresses()):
                continue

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
        if filters is None:
            filters = NmapFilters()
        matchedServices = []
        for service in self.Services:
            # Check if service matches filter
            if not (
                (filters.serviceFilterSet() and (filters.services == [] or service.name not in filters.services)) or
                (filters.portFilterSet() and (filters.ports == [] or not [port for port in service.ports if port in filters.ports])) or
                (filters.hostFilterSet() and not [host for host in service.hosts if filters.checkHost(self.Hosts[host.ip].getAddresses())])
            ):
                matchedServices.append(service)
        return matchedServices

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
                xState.set("state", "open")
                xService = ET.SubElement(xPort, "service")
                xService.set("name", port.service)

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
        self.services = []
        self.matched = True # Used for filtering
        self.filesWithHost = [] # List of nmap files host was found in

    def getAddresses(self):
        '''Returns all IP addresses for this host'''
        return [self.ip] + ([self.ipv6] if self.ipv6 else [])

    def getState(self):
        state = "up"
        if not self.alive:
            state = "down"
        return state

    def addPort(self, protocol, portId, service):
        self.addService(service)
        for port in self.ports:
            if port.portId == portId and port.protocol == protocol:
                # Port already exists, check if service is blank and add if possible
                if(len(port.service.strip()) == 0):
                    port.service = service
                return
        # Add port if function hasn't already exited
        self.ports.append(NmapPort(protocol, portId, service))

    def addService(self, service):
        if service not in self.services:
            self.services.append(service)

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
    def __init__(self, protocol, port, service):
        self.protocol = protocol
        self.portId = port
        self.service = service
        self.matched = True # Used for filtering

class NmapFilters():
    def __init__(self, defaultBool=True):
        self.hosts = []
        self.ports = []
        self.services = []
        self.mustHavePorts = defaultBool
        self.onlyAlive = defaultBool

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
                if filter.isIp:
                    if ipAddr == ipaddress.ip_address(filter.filter):
                        return True
                elif ipAddr in ipaddress.ip_network(filter.filter, strict=False):
                    return True
        return False

class NmapHostFilter():
    def __init__(self, filter, isIp):
        self.filter = filter
        self.isIp = isIp
        self.isNetwork = not isIp
