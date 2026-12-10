import os
import re
import sys
import ipaddress
import subprocess

import colorama
import tabulate

from nmap_parse import constants
from nmap_parse import settings
from nmap_parse import common
from nmap_parse import nmap

def supportsColour():
    """
    Return True if the running system's terminal supports color,
    and False otherwise. Honours the NO_COLOR convention (https://no-color.org).
    """
    if os.environ.get('NO_COLOR'):
        return False
    # isatty is not always implemented
    if not (hasattr(sys.stdout, 'isatty') and sys.stdout.isatty()):
        return False
    if sys.platform == 'win32':
        # Enables ANSI escape processing on Windows 10+ consoles (no-op elsewhere)
        colorama.just_fix_windows_console()
    return True


# Colour output green (successprint)
def sprint(*args, **kwargs):
    colouredPrint("\033[1;32m", args, kwargs)

# Print to stderr
def eprint(*args, **kwargs):
    colouredPrint("\033[1;31m", args, kwargs)

# Print text with specified colour code
def colouredPrint(colour, args, kwargs):
    if(not settings.colourSupported):
        print(*args, file=sys.stderr, **kwargs)
        return

    colouredArgs = [colour + str(arg) + "\033[1;m" for arg in args]
    print(*colouredArgs, file=sys.stderr, **kwargs)

# Print only if raw option hasnt been set
def hprint(*args, **kwargs):
    settings.printHumanFriendlyText
    if(settings.printHumanFriendlyText):
        print(*args, **kwargs)

def parsePortFilter(text):
    '''Parses an nmap-style port list such as "22,80,1-1024" into a set of ints.
    Raises ValueError with a readable message if any part is invalid.'''
    ports = set()
    for part in text.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            if '-' in part:
                start, end = (int(value) for value in part.split('-', 1))
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError("invalid port filter %r: expected ports or ranges like 22,80,1-1024" % part) from None
        if not (0 <= start <= end <= 65535):
            raise ValueError("invalid port filter %r: ports must be 0-65535 and ranges low-high" % part)
        ports.update(range(start, end + 1))
    return ports

def validatePortFilter(text):
    '''Validates a port filter string (used by the interactive shell), returning it tidied'''
    parsePortFilter(text)
    return ','.join(part.strip() for part in text.split(',') if part.strip())

def formatPortList(ports):
    '''Formats a collection of ports compactly, collapsing runs into ranges, e.g. "22,80-90,443"'''
    parts = []
    for port in sorted(ports):
        if parts and port == parts[-1][1] + 1:
            parts[-1][1] = port
        else:
            parts.append([port, port])
    return ','.join(str(start) if start == end else '%s-%s' % (start, end) for start, end in parts)

def getHeader(text):
    header = os.linesep + text + os.linesep
    header += '-' * len(text) + os.linesep
    return header

def header(text):
    hprint(getHeader(text))

def printUniquePorts(hosts, option=constants.PORT_OPT_DEFAULT, filters=None):
    textOutput = getUniquePortsOutput(hosts, option, filters=filters)
    textOutput.printToConsole()

def getUniquePortsOutput(hosts, option=constants.PORT_OPT_DEFAULT, filters=None):
    if filters is None:
        filters = nmap.NmapFilters()
    tcpPorts = set()
    udpPorts = set()
    allPorts = set()
    for ip in hosts:
        host = hosts[ip]
        tcpPorts = tcpPorts.union(host.getUniquePortIds('tcp', port_filter=filters.ports, service_filter=filters.services))
        udpPorts = udpPorts.union(host.getUniquePortIds('udp', port_filter=filters.ports, service_filter=filters.services))
    allPorts = tcpPorts.union(udpPorts)

    output = common.TextOutput()
    output.addHumn(getNmapFiltersString(filters))
    output.addHumn(getHeader('Unique open port list (%s)' % (option)))
    if option == constants.PORT_OPT_DEFAULT:
        output.addHumn(getHeader("TCP:"))
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(tcpPorts))))
        output.addHumn(getHeader("UDP:"))
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(udpPorts))))
        output.addHumn(getHeader("Combined:"))
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(allPorts))))
    elif option == constants.PORT_OPT_TCP:
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(tcpPorts))))
    elif option == constants.PORT_OPT_UDP:
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(udpPorts))))
    elif option == constants.PORT_OPT_COMBINED:
        output.addMain(re.sub(r'[\[\] ]','',str(sorted(allPorts))))
    return output

def getNmapFiltersString(filters):
    filterString = ""
    if filters.areFiltersSet() or filters.tcpwrapped != constants.TCPWRAPPED_SHOW or filters.includeOpenFiltered:
        filterString += getHeader("Output filtered by:")
        if filters.hostFilterSet():
            filterString += ("Host filter [host_filter]: %s" % ([filter.filter for filter in filters.hosts])) + os.linesep
        if filters.serviceFilterSet():
            filterString += ("Service filter [service_filter]: %s" % (filters.services)) + os.linesep
        if filters.portFilterSet():
            filterString += ("Port filter [port_filter]: %s" % formatPortList(filters.ports)) + os.linesep
        if filters.mustHavePorts:
            filterString += ("Must have ports filter [have_ports]: %s" % str(filters.mustHavePorts)) + os.linesep
        if filters.onlyAlive:
            filterString += ("Up filter [only_up]: %s" % str(filters.onlyAlive)) + os.linesep
        if filters.tcpwrapped != constants.TCPWRAPPED_SHOW:
            filterString += ("tcpwrapped ports [tcpwrapped]: %s" % filters.tcpwrapped) + os.linesep
        if filters.includeOpenFiltered:
            filterString += ("Include open|filtered ports [open_filtered]: True") + os.linesep
    return filterString

def printNmapFilters(filters):
    filterString = getNmapFiltersString(filters)
    if(len(filterString) > 0):
        hprint(filterString)
    

def getPortString(port, markPorts=True):
    '''Returns the port number with optional (tw)/(of) markers and colour'''
    portString = str(port.portId)
    if markPorts:
        if port.isTcpwrapped():
            portString += constants.MARKER_TCPWRAPPED
        if port.isOpenFiltered():
            portString += constants.MARKER_OPEN_FILTERED
    if settings.colourSupported and port.matched:
        if port.isTcpwrapped() or port.isOpenFiltered():
            colour = "\033[1;33m" # yellow: open but probably not a real service / not confirmed open
        else:
            colour = "\033[1;32m" # green
        portString = colour + portString + "\033[1;m"
    return portString

def getHostListOutput(nmapOutput, includePorts = True, filters = None, includeHostname = False, isTable = False, markPorts = None):
    '''Returns string representations of filtered hosts output'''
    if filters is None:
        filters = nmap.NmapFilters()
    if markPorts is None:
        markPorts = settings.printHumanFriendlyText

    output = common.TextOutput()
    output.addHumn(getNmapFiltersString(filters))
    output.addHumn(getHeader('Matched IP list'))

    headers = ["IP"]
    if(includeHostname):
        headers.append("Hostname")
    for protocol in constants.PROTOCOLS:
        headers.append(protocol)

    tableRows = []
    # Get all hosts that are up and matched filters
    hostsOutput = []
    for host in nmapOutput.getHosts(filters=filters):
        tableRow = [host.ip]
        curHostOutput = [host.ip, '']

        if(includeHostname):
            if(host.hostname == host.ip):
                tableRow.append('')
            else:
                tableRow.append(host.hostname)
                curHostOutput = [f"{host.ip} ({host.hostname})", '']

        for protocol in constants.PROTOCOLS: 
            fullPortsString = ''
            for port in [port for port in host.ports if port.protocol == protocol]:
                tmpPortString = getPortString(port, markPorts)
                if len(fullPortsString) > 0:
                    fullPortsString += ","
                fullPortsString += tmpPortString
            curHostOutput[1] += "%s:[%s]  " % (protocol,fullPortsString)
            tableRow.append(fullPortsString)
        hostsOutput.append(curHostOutput)
        tableRows.append(tableRow)

    if(isTable):
        output.addMain(tabulate.tabulate(tableRows, headers=headers, tablefmt="github"))
    else:
        for hostOutput in hostsOutput:
            if includePorts:
                output.addMain("%s\t%s" % (hostOutput[0], hostOutput[1]))
            else:
                output.addMain(hostOutput[0])
    return output

def getTcpwrappedOnlyHosts(nmapOutput, filters=None):
    '''Returns IPs of matching hosts whose open ports are all tcpwrapped (usually a firewall/proxy accepting every connection)'''
    return [host.ip for host in nmapOutput.getHosts(filters)
            if host.ports and all(port.isTcpwrapped() for port in host.ports)]

def printHosts(nmapOutput, includePorts = True, filters=None):
    textOutput = getHostListOutput(nmapOutput, includePorts=includePorts, filters=filters)
    textOutput.printToConsole()

# Order array of IPs
def sortIpList(ip_list):
    '''Sorts IPs numerically, IPv4 addresses before IPv6'''
    def sortKey(ip):
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    return sorted(ip_list, key=sortKey)

def printImportSummary(nmapOutput, detailed=True):
    if(detailed):
        for file in nmapOutput.FilesImported:
            sprint("Successfully loaded " + file)
    sprint(os.linesep + "Successfully loaded " + str(len(nmapOutput.FilesImported)) + " files")
    if len(nmapOutput.FilesFailedToImport) > 0:
        eprint("The following files failed to parse:")
        for file in nmapOutput.FilesFailedToImport:
            eprint("\t" + file)

def getServiceListOutput(nmapOutput, filters=None, verbose=False, includePorts=True):
    services = nmapOutput.getServices(filters)
    output = common.TextOutput()
    output.addHumn(getHeader('Service List'))
    first = True
    for service in services:
        if(verbose):
            if first:
                first = False
            else:
                output.addMain("")
        svcString = service.name
        if(includePorts):
            svcString += " " + str(sorted(service.ports))
        output.addMain(svcString)
        if verbose:
            for host in service.hosts:
                hostString = '  ' + host.ip 
                if(includePorts):
                    hostString += " " + str(sorted(host.ports))
                output.addMain(hostString)
    return output

def printServiceList(nmapOutput, filters=None, verbose=False):
    textOutput = getServiceListOutput(nmapOutput, filters=filters, verbose=verbose)
    textOutput.printToConsole()

# Execute commands
def executeCommands(cmd, nmapOutput, filters=None):
    if(filters is None):
        filters = nmap.NmapFilters()
    header('Running Commands')
    for host in nmapOutput.getHosts(filters):
        if len(host.ports) > 0:
            executeCommand(cmd, host.ip)

# Execute Single Command
def executeCommand(cmd, ip):
    # IPs come from (potentially untrusted) XML, so re-validate before passing to the shell
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        eprint("Refusing to run command for invalid IP address: %r" % ip)
        return
    curCommand = cmd + " " + ip
    hprint("Running command: '%s'" % curCommand)
    process = subprocess.run(curCommand, shell=True, stdout=subprocess.PIPE, text=True, errors='replace')
    output = process.stdout
    hprint("Finished running command: %s" % curCommand)
    header("OUTPUT for '%s':" % curCommand)
    if output.strip() == '':
        print('<none>')
    else:
        print(output.rstrip())
    print('')

def printAliveIps(nmapOutput, filters=None):
    header('Alive IP list')
    # Get all hosts that are up and matched filters
    for ip in nmapOutput.getAliveHosts(filters):
        print("%s" % (ip))

def getFilesInDir(directory, filter='', recurse=False):
    allFiles = []
    regex = re.compile(filter)
    if(recurse):
        for root, dirs, files in os.walk(directory):
            allFiles.extend([os.path.join(root, file) for file in files if regex.match(os.path.join(root, file))])
    else:
        allFiles.extend([os.path.join(directory, file) for file in os.listdir(directory) if regex.match(os.path.join(directory, file))])
    return allFiles

def stringToHostFilter(filterString):
    hostFilter = []
    rawHostFilterString = filterString
    # Remove any excess white space (start/end/between commas)
    curHostFilterString = rawHostFilterString.strip() #re.sub(r'[^\d\./,]', '', rawHostFilterString)
    # Split filter on comma, ignore empty entries and assign to filter
    tmpHostFilter = [ip.strip() for ip in curHostFilterString.split(',') if len(ip) > 0]
    for curHostFilter in tmpHostFilter:
        isFilename = False
        curFilters = []
        # Check is specified filter is a file and attempt to load each line if it is
        if(os.path.isfile(curHostFilter)):
            isFilename = True
            try:
                with open(curHostFilter, 'r') as fhFile:
                    for line in fhFile:
                        if(len(line.strip()) > 0):
                            curFilters.append(line.strip())
            except (OSError, UnicodeDecodeError):
                eprint("Failed to load contents of: " + curHostFilter)
        else:
            curFilters.append(curHostFilter)
        
        for filter in curFilters:
            validFilter = False
            isIp = False
            try:
                ipaddress.ip_address(filter)
                validFilter = True
                isIp = True
            except ValueError:
                pass

            try:
                ipaddress.ip_network(filter)
                validFilter = True
            except ValueError:
                pass
            if(validFilter):
                hostFilter.append(nmap.NmapHostFilter(filter, isIp))
            else:
                if(isFilename):
                    eprint("Invalid host filter (within %s) option ignored: %s" % (curHostFilter, filter))
                else:
                    eprint("Invalid host filter option ignored: " + filter)
    return hostFilter

def getHostDetails(host):
    output = common.TextOutput()
    # Get overview
    output.addHumn(getHeader("Overview"))
    output.addMain("IP: %s" % host.ip)
    if(host.ipv6):
        output.addMain("IPv6: %s" % host.ipv6)
    if(host.mac):
        output.addMain("MAC: %s" % host.mac)
    if(host.hostname and host.ip != host.hostname):
        output.addMain("Hostname: %s" % host.hostname)
    output.addMain("State: %s" % host.getState())
    totalOpen = 0
    for protocol in constants.PROTOCOLS:
        ports = [port for port in host.ports if port.protocol == protocol]
        openPorts = [port for port in ports if not port.isOpenFiltered()]
        totalOpen += len(openPorts)
        notes = []
        tcpwrappedCount = len([port for port in openPorts if port.isTcpwrapped()])
        if tcpwrappedCount:
            notes.append("%s tcpwrapped" % tcpwrappedCount)
        openFilteredCount = len(ports) - len(openPorts)
        if openFilteredCount:
            notes.append("+%s open|filtered" % openFilteredCount)
        output.addMain("%s ports open: %s%s" % (protocol.upper(), len(openPorts), " (%s)" % ", ".join(notes) if notes else ""))
    output.addMain("Total ports open: %s" % totalOpen)

    # Output port details (all recorded ports, regardless of filter options)
    output.addHumn(getHeader("Ports / Services"))
    portTableHeaders = ['Port', 'Protocol', 'State', 'Service', 'Version']
    portRows = [[port.portId, port.protocol, port.state, port.service, port.getVersionString()]
                for port in sorted(host.ports, key=lambda port: (port.protocol, port.portId))]
    output.addMain(tabulate.tabulate(portRows, headers = portTableHeaders, tablefmt="github"))

    # Output files found in
    output.addHumn(getHeader("Files Containing Host"))
    if(len(host.filesWithHost) == 0):
        output.addErrr("Host not present within any files")
    else:
        for file in host.filesWithHost:
            output.addMain(file)
    
    return output

def getNmapFiles(fileOrDir, recurse=False):
    if os.path.isdir(fileOrDir):
        return getFilesInDir(fileOrDir, filter=r'.*\.xml$', recurse=recurse)
    else:
        return [fileOrDir]