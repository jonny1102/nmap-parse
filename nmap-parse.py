#!/usr/bin/env python3
# Convenience wrapper so the tool can still be run directly from a clone:
#   ./nmap-parse.py [options] files...
# The installed command is `nmap-parse` (see README).
from nmap_parse.cli import main

if __name__ == "__main__":
    main()
