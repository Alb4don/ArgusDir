#!/usr/bin/env python3
import sys

from argusdir import __version__ as TOOL_VERSION
from argusdir.checkpoint import Checkpoint
from argusdir.cli import build_scan_parser as build_parser
from argusdir.cli import scan_entry as main
from argusdir.engine import STOP_EVENT, Scanner
from argusdir.runtime import load_wordlist
from argusdir.store import LearningStore
from argusdir.validation import is_safe_path_token

__all__ = [
    "STOP_EVENT", "TOOL_VERSION", "Checkpoint", "LearningStore", "Scanner",
    "build_parser", "is_safe_path_token", "load_wordlist", "main",
]

if __name__ == "__main__":
    sys.exit(main())
