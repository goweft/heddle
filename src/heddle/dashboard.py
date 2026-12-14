#!/usr/bin/env python3
"""Heddle Web Dashboard.

Entry point: `heddle-dashboard` (registered in pyproject.toml).

    heddle-dashboard [PORT] [--host HOST]

Binds to 127.0.0.1 by default. The dashboard has no authentication and
shows agent configs, the audit log and the credential policy, so only
bind it to an address reachable from devices you trust.
"""
import argparse
import sys

import uvicorn

from heddle.security.netguard import is_loopback
from heddle.web.api import create_app

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8300


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog="heddle-dashboard")
    parser.add_argument("port", nargs="?", type=int, default=DEFAULT_PORT,
                        help=f"port to listen on (default {DEFAULT_PORT})")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"bind address (default {DEFAULT_HOST}); the dashboard "
                             "has no authentication")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not is_loopback(args.host):
        print(f"Warning: binding the dashboard to {args.host}. It has no "
              "authentication: anyone who can reach this address can read agent "
              "configs, the audit log and the credential policy.", file=sys.stderr)
    print(f"\n  Heddle Dashboard: http://{args.host}:{args.port}\n")
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
