#!/usr/bin/env python3
"""Build the first-party UI using the existing locked Go toolchain, without downloads."""
import argparse
import json
from go_build import build_component
from tailgate import ROOT


def build(platform, output):
    receipt = build_component(
        ROOT,
        'tailgate-admin',
        'components/admin',
        platform,
        output,
        schema_version=1,
        sort_keys=True,
    )
    print(json.dumps({k: v for k, v in receipt.items() if k != 'source_files'}, indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--platform',required=True,choices=['darwin_arm64','linux_arm64','linux_amd64'])
    p.add_argument('--output',required=True);a=p.parse_args();build(a.platform,a.output)
