#!/usr/bin/env python3
import sys

from argusdir.cli import build_triage_parser as build_parser
from argusdir.cli import triage_entry as main
from argusdir.triage import SEVERITY_RANK, TriageSession, load_findings, triage_finding

__all__ = ["SEVERITY_RANK", "TriageSession", "build_parser", "load_findings", "main", "triage_finding"]

if __name__ == "__main__":
    sys.exit(main())
