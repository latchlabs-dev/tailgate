#!/usr/bin/env python3
"""Build the Go migration gateway offline with the locked toolchain."""
import argparse
import json
from go_build import build_component
from tailgate import ROOT


def build(platform, output):
    receipt = build_component(
        ROOT,
        'tailgate-gateway',
        'components/gateway',
        platform,
        output,
    )
    print(json.dumps({k: v for k, v in receipt.items() if k != 'source_files'}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform', required=True, choices=['linux_arm64','linux_amd64'])
    parser.add_argument('--output', required=True)
    args = parser.parse_args(); build(args.platform, args.output)
