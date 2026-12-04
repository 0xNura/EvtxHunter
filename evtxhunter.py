#!/usr/bin/env python3
"""Top-level CLI entrypoint for EvtxHunter."""

from __future__ import annotations

import sys

from evtxhunter.cli import run_cli


if __name__ == "__main__":
    sys.exit(run_cli())
