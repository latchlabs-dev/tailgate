"""Unit tests for shared Go build, hashing, and receipt helpers."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import go_build


def _write_lock(root, go_version='1.27.4'):
    lock = {
        'components': {
            'tailscale': {
                'derper_build': {
                    'go_version': go_version,
                }
            }
        }
    }
    (root / 'versions.lock.json').write_text(json.dumps(lock))


class GoBuildHelpersTest(unittest.TestCase):
    def test_verify_go_version_accepts_locked_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_lock(root, '1.27.4')
            with patch.object(
                go_build.subprocess,
                'check_output',
                return_value='go version go1.27.4 linux/arm64\n',
            ):
                self.assertEqual(go_build.verify_go_version(root), '1.27.4')

            with patch.object(
                go_build.subprocess,
                'check_output',
                return_value='go version go1.26.0 linux/arm64\n',
            ):
                with self.assertRaisesRegex(ValueError, 'custom mismatch'):
                    go_build.verify_go_version(root, message='custom mismatch')

            with patch.object(
                go_build.subprocess,
                'check_output',
                return_value='unexpected',
            ):
                with self.assertRaises(ValueError):
                    go_build.verify_go_version(root)

    def test_go_env_offline_and_online_modes(self):
        with patch.dict(os.environ, {'PATH': '/usr/bin', 'GOPROXY': 'https://proxy.golang.org'}, clear=True):
            offline = go_build.go_env('linux_arm64', offline=True)
            self.assertEqual(offline['GOOS'], 'linux')
            self.assertEqual(offline['GOARCH'], 'arm64')
            self.assertEqual(offline['GOTOOLCHAIN'], 'local')
            self.assertEqual(offline['GOWORK'], 'off')
            self.assertEqual(offline['GOPROXY'], 'off')
            self.assertEqual(offline['GOSUMDB'], 'off')
            self.assertEqual(offline['CGO_ENABLED'], '0')

            online = go_build.go_env('darwin_arm64', offline=False)
            self.assertEqual(online['GOOS'], 'darwin')
            self.assertEqual(online['GOARCH'], 'arm64')
            self.assertEqual(online['GOTOOLCHAIN'], 'local')
            self.assertEqual(online['GOPROXY'], 'https://proxy.golang.org')
            self.assertNotIn('GOWORK', online)
            self.assertNotIn('GOSUMDB', online)
            self.assertNotIn('CGO_ENABLED', online)

    def test_sha256_file_and_hash_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sub').mkdir()
            (root / 'b.txt').write_bytes(b'bravo')
            (root / 'sub' / 'a.txt').write_bytes(b'alpha')

            tree = go_build.hash_tree(root)
            self.assertEqual(list(tree.keys()), ['b.txt', 'sub/a.txt'])
            self.assertEqual(tree['b.txt'], hashlib.sha256(b'bravo').hexdigest())
            self.assertEqual(tree['sub/a.txt'], hashlib.sha256(b'alpha').hexdigest())
            self.assertEqual(go_build.sha256_file(root / 'b.txt'), tree['b.txt'])

            (root / 'sub' / 'a.txt').write_bytes(b'modified')
            self.assertNotEqual(go_build.hash_tree(root)['sub/a.txt'], tree['sub/a.txt'])

    def test_build_component_receipt_formats_for_admin_and_gateway(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_lock(root, '1.27.4')
            for comp in ('admin', 'gateway'):
                src = root / 'components' / comp
                src.mkdir(parents=True)
                (src / 'main.go').write_text(f'package main // {comp}\n')

            def fake_run(cmd, cwd=None, env=None, check=False):
                out_idx = cmd.index('-o') + 1
                Path(cmd[out_idx]).write_bytes(b'fake-binary-' + Path(cwd).name.encode())

            with patch.object(
                go_build.subprocess,
                'check_output',
                return_value='go version go1.27.4 linux/arm64\n',
            ), patch.object(go_build.subprocess, 'run', side_effect=fake_run) as run_mock:
                admin_out = root / 'out' / 'tailgate-admin'
                admin_receipt = go_build.build_component(
                    root,
                    'tailgate-admin',
                    'components/admin',
                    'darwin_arm64',
                    admin_out,
                    schema_version=1,
                    sort_keys=True,
                )
                self.assertEqual(admin_receipt['schema_version'], 1)
                self.assertEqual(admin_receipt['component'], 'tailgate-admin')
                self.assertEqual(admin_receipt['platform'], 'darwin_arm64')
                admin_raw = (root / 'out' / 'tailgate-admin.receipt.json').read_text()
                self.assertEqual(
                    admin_raw,
                    json.dumps(admin_receipt, indent=2, sort_keys=True) + '\n',
                )
                admin_cmd = run_mock.call_args_list[0].args[0]
                self.assertEqual(
                    admin_cmd[:4],
                    ['go', 'build', '-trimpath', '-buildvcs=false'],
                )

                gw_out = root / 'out' / 'tailgate-gateway'
                gw_receipt = go_build.build_component(
                    root,
                    'tailgate-gateway',
                    'components/gateway',
                    'linux_arm64',
                    gw_out,
                )
                self.assertNotIn('schema_version', gw_receipt)
                self.assertEqual(gw_receipt['component'], 'tailgate-gateway')
                gw_raw = (root / 'out' / 'tailgate-gateway.receipt.json').read_text()
                self.assertEqual(
                    gw_raw,
                    json.dumps(gw_receipt, indent=2, sort_keys=False) + '\n',
                )

    def test_verify_component_receipt_failure_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_lock(root, '1.27.4')
            source = root / 'components' / 'admin'
            source.mkdir(parents=True)
            (source / 'main.go').write_text('package main\n')
            artifacts = root / 'artifacts'
            artifacts.mkdir()
            binary = artifacts / 'tailgate-admin'
            binary.write_bytes(b'compiled-admin')

            receipt = {
                'schema_version': 1,
                'component': 'tailgate-admin',
                'platform': 'linux_arm64',
                'go_version': '1.27.4',
                'sha256': go_build.sha256_file(binary),
                'source_files': go_build.hash_tree(source),
            }
            receipt_path = artifacts / 'tailgate-admin.receipt.json'
            receipt_path.write_text(json.dumps(receipt))

            # Valid receipt passes
            loaded = go_build.verify_component_receipt(
                root, artifacts, 'tailgate-admin', 'components/admin', 'linux_arm64'
            )
            self.assertEqual(loaded['sha256'], receipt['sha256'])

            # Tampered source file fails
            (source / 'main.go').write_text('package main // tampered\n')
            with self.assertRaises(ValueError):
                go_build.verify_component_receipt(
                    root, artifacts, 'tailgate-admin', 'components/admin', 'linux_arm64'
                )
            (source / 'main.go').write_text('package main\n')

            # Tampered binary fails when check_binary=True, passes when check_binary=False
            binary.write_bytes(b'tampered-binary')
            with self.assertRaises(ValueError):
                go_build.verify_component_receipt(
                    root, artifacts, 'tailgate-admin', 'components/admin', 'linux_arm64',
                    check_binary=True,
                )
            loaded_unchecked = go_build.verify_component_receipt(
                root, artifacts, 'tailgate-admin', 'components/admin', 'linux_arm64',
                check_binary=False,
            )
            self.assertEqual(loaded_unchecked['sha256'], receipt['sha256'])
            binary.write_bytes(b'compiled-admin')

            # Mismatched platform fails
            with self.assertRaises(ValueError):
                go_build.verify_component_receipt(
                    root, artifacts, 'tailgate-admin', 'components/admin', 'linux_amd64'
                )

            # Mismatched Go version fails
            _write_lock(root, '1.28.0')
            with self.assertRaises(ValueError):
                go_build.verify_component_receipt(
                    root, artifacts, 'tailgate-admin', 'components/admin', 'linux_arm64'
                )

    def test_build_probe_preserves_trimpath_without_buildvcs_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_lock(root, '1.27.4')
            out = root / 'probe'
            with patch.object(
                go_build.subprocess,
                'check_output',
                return_value='go version go1.27.4 linux/arm64\n',
            ), patch.object(go_build.subprocess, 'run') as run_mock:
                go_build.build_probe(root, 'tools/probe.go', out)
                cmd = run_mock.call_args.args[0]
                env = run_mock.call_args.kwargs['env']
                self.assertEqual(
                    cmd,
                    ['go', 'build', '-trimpath', '-o', str(out), str(root / 'tools/probe.go')],
                )
                self.assertNotIn('-buildvcs=false', cmd)
                self.assertEqual(env['GOTOOLCHAIN'], 'local')
                self.assertEqual(env['GOPROXY'], 'off')
                self.assertEqual(env['GOOS'], 'linux')
                self.assertEqual(env['GOARCH'], 'arm64')

                go_build.build_probe(root, 'tools/gateway-probe.go', out, disable_buildvcs=True)
                cmd2 = run_mock.call_args.args[0]
                self.assertIn('-buildvcs=false', cmd2)

    def test_standalone_spec_from_file_location_without_tools_on_sys_path(self):
        saved_path = list(sys.path)
        saved_mod = sys.modules.pop('go_build', None)
        try:
            sys.path = [p for p in sys.path if Path(p).resolve() != TOOLS.resolve()]
            for name, filename in (
                ('tailgate_standalone', 'tailgate.py'),
                ('render_site_standalone', 'render-public-site.py'),
            ):
                spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                self.assertTrue(hasattr(mod, 'go_build'))
        finally:
            sys.path = saved_path
            if saved_mod is not None:
                sys.modules['go_build'] = saved_mod


if __name__ == '__main__':
    unittest.main()
