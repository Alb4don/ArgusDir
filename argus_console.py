#!/usr/bin/env python3
import sys

from argusdir.cli import build_console_parser as build_parser
from argusdir.cli import console_entry as main
from argusdir.console import Console

__all__ = ["Console", "build_parser", "main"]

if __name__ == "__main__":
    sys.exit(main())
