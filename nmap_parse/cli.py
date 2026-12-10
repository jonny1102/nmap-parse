#
# Script to help extract useful information from one or more nmap files
# Also provides interactive prompt with filtering
#
# Created By: Jonathon Orr
# Email: scripts@jonathonorr.co.uk

import sys

from argparse import ArgumentParser

from nmap_parse import __version__
from nmap_parse import constants
from nmap_parse import interactive
from nmap_parse import settings
from nmap_parse import helpers
from nmap_parse import nmap


def configureOutputEncoding():
    '''Avoid UnicodeEncodeError when output goes to a legacy code page (e.g. redirected output on Windows).
    Redirected/piped output is written as UTF-8; anything a console can't display is replaced rather than crashing.'''
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, 'encoding', None) or '').lower().replace('-', '')
        if encoding == 'utf8' or not hasattr(stream, 'reconfigure'):
            continue
        try:
            if stream.isatty():
                stream.reconfigure(errors='replace')
            else:
                stream.reconfigure(encoding='utf-8', errors='replace')
        except (ValueError, OSError):
            pass


def buildParser():
    parser = ArgumentParser(prog="nmap-parse", description="Parse, filter and summarise one or more nmap XML files")
    parser.add_argument("files", nargs="*", metavar="FILE_OR_DIR", help="nmap XML files or directories containing XML files")
    parser.add_argument("-p", "--port", dest="ports", help="Optional port filter argument e.g. 80 or 80,443 or 1-1024,8080", metavar="PORTS")
    parser.add_argument("--service", dest="svcFilter", help="Optional service filter argument e.g. http or ntp,http")
    parser.add_argument("--tcpwrapped", choices=constants.TCPWRAPPED_OPTIONS, default=constants.TCPWRAPPED_SHOW,
                        help="How to treat tcpwrapped ports: show them marked (tw) (default), hide them, or only show them")
    parser.add_argument("--open-filtered", dest="openFiltered", action="store_true",
                        help="Include open|filtered ports (usually UDP), marked (of)")
    parser.add_argument("-e","--exec", dest="cmd", help="Script or tool to run on each IP remaining after port filter is applied. IP will be appended to end of script command line", metavar="CMD")
    parser.add_argument("-l","--iplist", dest="ipList", action="store_true", help="Print plain list of matching IPs")
    parser.add_argument("-a","--alive-hosts", dest="aliveHosts", action="store_true", help="Print plain list of all alive IPs")
    parser.add_argument("-s","--service-list", dest="servicelist", action="store_true", help="Also print list of unique services with names")
    parser.add_argument("-S","--host-summary", dest="hostSummary", action="store_true", help="Show summary of scanned/alive hosts (default)")
    parser.add_argument("-v","--verbose", dest="verbose", action="store_true", help="Verbose service list")
    parser.add_argument("-u", "--unique-ports", dest="uniquePorts", action="store_true", default=False, help="Print list of unique open ports")
    parser.add_argument("-R","--raw", dest="raw", action="store_true", help="Only print raw output (no headers)")
    parser.add_argument("-r","--recurse", dest="recurse", action="store_true", help="Recurse subdirectories if directory provided for nmap files")
    parser.add_argument("-i","--interactive", dest="interactive", action="store_true", help="Enter interactive shell")
    parser.add_argument("-c","--combine", dest="combine", metavar="FILENAME", help="Combine all input files into single nmap-parse compatible xml file")
    parser.add_argument("--imported-files", dest="importedFiles", action="store_true", help="List successfully imported files")
    parser.add_argument("-V","--version", action="version", version="Nmap Parse Version %s" % __version__, help="Print version info")
    return parser


def main(argv=None):
    configureOutputEncoding()
    parser = buildParser()
    options = parser.parse_args(argv)

    # Determine whether to output headings
    settings.printHumanFriendlyText = not options.raw
    settings.colourSupported = helpers.supportsColour()

    # Find all XML files
    nmapXmlFilenames = []
    for arg in options.files:
        nmapXmlFilenames.extend(helpers.getNmapFiles(arg, recurse=options.recurse))

    # Exit if no XML files found
    if nmapXmlFilenames == []:
        print('No Nmap XML files found.\n', file=sys.stderr)
        parser.print_help(sys.stderr)
        sys.exit(1)

    filters = nmap.NmapFilters()
    filters.tcpwrapped = options.tcpwrapped
    filters.includeOpenFiltered = options.openFiltered
    if not options.interactive:
        # Check if only specific ports should be parsed
        if options.ports:
            try:
                filters.ports = helpers.parsePortFilter(options.ports)
            except ValueError as ex:
                parser.error(str(ex))
            helpers.hprint('Set port filter to %s' % helpers.formatPortList(filters.ports))

        # Check if only specific services should be parsed
        if options.svcFilter:
            filters.services = [svc.strip() for svc in options.svcFilter.split(',') if svc.strip()]
            helpers.hprint('Set service filter to %s' % filters.services)

    # Parse nmap files
    nmapOutput = nmap.NmapOutput(nmapXmlFilenames)
    # Output successfully loaded and any failed files
    helpers.printImportSummary(nmapOutput, False)

    # Print import summary if requested
    if options.importedFiles:
        helpers.header("Import Summary")
        helpers.printImportSummary(nmapOutput, True)

    # Check if default flags were used
    defaultFlags = not (options.ipList or options.aliveHosts or options.servicelist or options.verbose
                        or options.cmd or options.combine or options.uniquePorts or options.importedFiles)

    if options.combine:
        nmapOutput.generateNmapParseXml(options.combine)

    if options.interactive:
        enterInteractiveShell(nmapOutput)
        return

    if defaultFlags:
        defaultFilters = nmap.NmapFilters()
        defaultFilters.onlyAlive = False
        defaultFilters.mustHavePorts = False
        defaultFilters.tcpwrapped = filters.tcpwrapped
        defaultFilters.includeOpenFiltered = filters.includeOpenFiltered
        helpers.printHosts(nmapOutput, filters=defaultFilters)
        helpers.printUniquePorts(nmapOutput.getHostDictionary(), filters=defaultFilters)

    if options.ipList:
        helpers.printHosts(nmapOutput, filters=filters)

    if options.uniquePorts:
        helpers.printUniquePorts(nmapOutput.getHostDictionary(filters=filters), filters=filters)

    if options.aliveHosts:
        helpers.printAliveIps(nmapOutput, filters=filters)

    if options.servicelist or options.verbose:
        helpers.printServiceList(nmapOutput, filters=filters, verbose=options.verbose)

    if options.cmd:
        helpers.executeCommands(options.cmd, nmapOutput, filters=filters)

    if settings.printHumanFriendlyText and (defaultFlags or options.hostSummary):
        helpers.hprint("\nSummary\n-------")
        helpers.hprint("Total hosts: %s" % str(len(nmapOutput.Hosts)))
        helpers.hprint("Alive hosts: %s" % str(len(nmapOutput.getAliveHosts(filters))))
        tcpwrappedOnly = helpers.getTcpwrappedOnlyHosts(nmapOutput, filters)
        if tcpwrappedOnly and filters.tcpwrapped == constants.TCPWRAPPED_SHOW:
            helpers.hprint("Hosts with only tcpwrapped ports: %s (--tcpwrapped hide excludes them)" % len(tcpwrappedOnly))

def enterInteractiveShell(nmapOutput):
    prompt = interactive.NmapTerminal(nmapOutput)
    sys.exit(prompt.cmdloop())

if __name__ == "__main__":
    main()
