from pathlib import Path

import pytest

from nmap_parse import nmap, settings

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def plain_output():
    """Disable colour and headings so output is predictable."""
    settings.printHumanFriendlyText = False
    settings.colourSupported = False
    yield
    settings.printHumanFriendlyText = True
    settings.colourSupported = True


@pytest.fixture
def scan_a():
    return str(FIXTURES / "scan_a.xml")


@pytest.fixture
def scan_b():
    return str(FIXTURES / "scan_b.xml")


@pytest.fixture
def scan_c():
    return str(FIXTURES / "scan_c.xml")


@pytest.fixture
def both_scans(scan_a, scan_b):
    return nmap.NmapOutput([scan_a, scan_b])


@pytest.fixture
def all_scans(scan_a, scan_b, scan_c):
    return nmap.NmapOutput([scan_a, scan_b, scan_c])


def filters(**kwargs):
    """Build an NmapFilters with the given attributes overridden."""
    f = nmap.NmapFilters()
    for key, value in kwargs.items():
        setattr(f, key, value)
    return f
