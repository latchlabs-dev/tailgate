"""Shared stdlib-only Go toolchain verification, build, hashing, and receipt helpers."""
import hashlib
import json
import os
from pathlib import Path
import subprocess


def _read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def hash_tree(directory):
    root = Path(directory)
    return {
        str(p.relative_to(root)): sha256_file(p)
        for p in sorted(root.rglob('*'))
        if p.is_file()
    }


def locked_go_version(root):
    lock = _read_json(Path(root) / 'versions.lock.json')
    return lock['components']['tailscale']['derper_build']['go_version']


def verify_go_version(root, *, message='Installed Go differs from locked toolchain'):
    version = locked_go_version(root)
    parts = subprocess.check_output(['go', 'version'], text=True).split()
    actual = parts[2] if len(parts) > 2 else ''
    if actual != 'go' + version:
        raise ValueError(message)
    return version


def go_env(platform, *, offline=True):
    goos, goarch = platform.split('_')
    env = dict(os.environ, GOOS=goos, GOARCH=goarch, GOTOOLCHAIN='local')
    if offline:
        env.update(GOWORK='off', GOPROXY='off', GOSUMDB='off', CGO_ENABLED='0')
    return env


def build_component(
    root,
    component,
    source_rel,
    platform,
    output,
    *,
    schema_version=None,
    sort_keys=False,
):
    go_version = verify_go_version(root)
    source = Path(root) / source_rel
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    env = go_env(platform, offline=True)
    subprocess.run(
        ['go', 'build', '-trimpath', '-buildvcs=false', '-o', str(output), '.'],
        cwd=source,
        env=env,
        check=True,
    )
    receipt = {}
    if schema_version is not None:
        receipt['schema_version'] = schema_version
    receipt.update({
        'component': component,
        'platform': platform,
        'go_version': go_version,
        'dependencies': 'Go standard library only',
        'sha256': sha256_file(output),
        'source_files': hash_tree(source),
    })
    receipt_path = output.with_name(output.name + '.receipt.json')
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=sort_keys) + '\n')
    return receipt


def verify_component_receipt(
    root,
    artifacts,
    component,
    source_rel,
    platform,
    *,
    check_binary=True,
    go_version=None,
    message=None,
):
    root = Path(root)
    artifacts = Path(artifacts)
    expected_go = go_version if go_version is not None else locked_go_version(root)
    receipt = _read_json(artifacts / (component + '.receipt.json'))
    actual = hash_tree(root / source_rel)
    if (
        receipt['platform'] != platform
        or receipt['source_files'] != actual
        or receipt['go_version'] != expected_go
    ):
        raise ValueError(message or (component + ' differs from current source/build receipt'))
    if check_binary and sha256_file(artifacts / component) != receipt['sha256']:
        raise ValueError(message or (component + ' differs from current source/build receipt'))
    return receipt


def build_probe(
    root,
    source_rel,
    output,
    platform='linux_arm64',
    *,
    disable_buildvcs=False,
    message='Probe build requires locked Go toolchain',
):
    verify_go_version(root, message=message)
    env = go_env(platform, offline=True)
    cmd = ['go', 'build', '-trimpath']
    if disable_buildvcs:
        cmd.append('-buildvcs=false')
    cmd.extend(['-o', str(output), str(Path(root) / source_rel)])
    subprocess.run(cmd, env=env, check=True)
