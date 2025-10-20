#!/usr/bin/env python
"""Indicators of compromise (IoC) scanning tool.

This script can take a blob of text that "should" contain MD5 hashes
and scan a machine looking for files that match.  It will report the
location of each mataching file as well as a summary containing the
tallies by hash.  Execution time is also reported.

This script should be run as a priveledged user.

Usage:
  ioc-scan [--log-level=LEVEL] [--stdin | --file=hashfile] [--target=root]
  ioc-scan (-h | --help)

Options:
  -h --help              Show this message.
  -f --file=hashfile     Search for hashes in specified file.
  -L --log-level=LEVEL   If specified, then the log level will be set to
                         the specified value.  Valid values are "debug", "info",
                         "warning", "error", and "critical". [default: warning]
  -s --stdin             Search for hashes on stdin.
  -t --target=root       Scan target root directory. [default: /]
"""

import logging
import sys

import docopt

from ._version import __version__
from . import ioc_scanner


def main():
    """Set up logging and call the ioc-scanner."""
    # Parse command line arguments
    args = docopt.docopt(__doc__, version=__version__)
    
    # Set up logging
    log_level = args['--log-level'].upper()
    logging.basicConfig(level=getattr(logging, log_level))
    
    # Determine input source
    if args['--stdin']:
        hash_source = sys.stdin
    elif args['--file']:
        hash_source = args['--file']
    else:
        hash_source = None
    
    # Get target directory
    target_root = args['--target']
    
    # Call the ioc scanner
    return ioc_scanner.scan(hash_source, target_root)


if __name__ == "__main__":
    sys.exit(main())
