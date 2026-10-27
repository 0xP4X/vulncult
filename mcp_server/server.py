#!/usr/bin/env python3
"""Run the VulnCult MCP server from the repository root."""

from __future__ import annotations

import sys
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1] / "claude-plugin" / "server"
sys.path.insert(0, str(SERVER_DIR))

from vulncult_mcp import main  # noqa: E402

if __name__ == "__main__":
    main()
