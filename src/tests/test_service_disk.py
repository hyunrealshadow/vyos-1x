# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 2 or later as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vyos import service_disk as sd


class TestServiceDiskValidation(unittest.TestCase):
    def test_empty_config_allowed(self):
        sd.validate_service_disk_config({})

    def test_requires_single_source_identifier(self):
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'fs_type': 'ext4'})
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'uuid': '1111-2222', 'label': 'srv'})

    def test_valid_uuid_config(self):
        sd.validate_service_disk_config({
            'uuid': '12345678-abcd-ef01-2345-6789abcdef01',
            'fs_type': 'ext4',
            'options': 'defaults,noatime',
            'systemd': {
                'auto_load': {},
                'exclude': ['debug.service'],
                'unit': ['sing-box.service', 'ddns.timer'],
                'before_router': ['early-helper.service'],
            },
        })

    def test_rejects_bad_inputs(self):
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'uuid': 'bad uuid;rm'})
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'label': 'my label'})
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'uuid': 'aaaa-bbbb', 'fs_type': 'ntfs'})
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({'uuid': 'aaaa-bbbb', 'options': 'noatime;bad'})
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({
                'uuid': 'aaaa-bbbb',
                'systemd': {'unit': ['../evil.service']},
            })
        with self.assertRaises(ValueError):
            sd.validate_service_disk_config({
                'uuid': 'aaaa-bbbb',
                'systemd': {'unit': ['not-a-unit.conf']},
            })


class TestServiceDiskRendering(unittest.TestCase):
    def test_normalize_mount_options_enforces_nofail_and_timeout(self):
        self.assertEqual(
            sd.normalize_mount_options(None),
            'defaults,noatime,nofail,x-systemd.device-timeout=15s',
        )
        self.assertEqual(
            sd.normalize_mount_options('noatime,nofail,x-systemd.device-timeout=30s'),
            'noatime,nofail,x-systemd.device-timeout=30s',
        )
        self.assertEqual(
            sd.normalize_mount_options('noatime,noatime,discard'),
            'noatime,discard,nofail,x-systemd.device-timeout=15s',
        )

    def test_render_srv_mount_unit(self):
        rendered = sd.render_srv_mount_unit('/dev/disk/by-uuid/abc-123', fs_type='ext4')
        self.assertIn('What=/dev/disk/by-uuid/abc-123', rendered)
        self.assertIn('Where=/srv', rendered)
        self.assertIn('Type=ext4', rendered)
        self.assertIn('nofail', rendered)
        self.assertIn('x-systemd.device-timeout=15s', rendered)

        rendered_auto = sd.render_srv_mount_unit('/dev/disk/by-label/vyos-srv', fs_type='auto')
        self.assertNotIn('Type=', rendered_auto)

    def test_render_unit_dropin(self):
        with_router = sd.render_unit_dropin(wait_for_router=True)
        self.assertIn('Requires=srv.mount', with_router)
        self.assertIn('After=srv.mount vyos-router.service network-online.target', with_router)

        without_router = sd.render_unit_dropin(wait_for_router=False)
        self.assertIn('After=srv.mount\n', without_router)
        self.assertNotIn('vyos-router.service', without_router)

    def test_source_udev_path_and_blkid_fallback(self):
        self.assertEqual(
            sd.source_udev_path({'uuid': 'abc-123'}),
            ('uuid', 'abc-123', '/dev/disk/by-uuid/abc-123'),
        )
        with tempfile.NamedTemporaryFile() as tmp:
            def fake_run(cmd):
                if cmd == ['blkid', '-U', 'abc-123']:
                    return 0, f'{tmp.name}\n', ''
                return 1, '', ''

            with patch('vyos.service_disk.os.path.exists', side_effect=lambda p: p == tmp.name):
                self.assertEqual(
                    sd.resolve_source_device({'uuid': 'abc-123'}, runner=fake_run),
                    tmp.name,
                )


class TestServiceDiskDiscoveryAndSelection(unittest.TestCase):
    def test_discover_and_select_auto_load(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for name in (
                'app.service',
                'tick.service',
                'tick.timer',
                'sock.service',
                'sock.socket',
                'worker@.service',
                'ignored.service',
                'web.container',
                'appnet.network',
                '.hidden.service',
                'README.md',
            ):
                Path(tmpdir, name).write_text('[Unit]\n', encoding='utf-8')
            Path(tmpdir, 'app.service.d').mkdir()
            Path(tmpdir, 'app.service.d', '10-env.conf').write_text('[Service]\n', encoding='utf-8')

            discovered = sd.discover_srv_systemd_files(tmpdir)
            self.assertEqual(
                discovered['units'],
                [
                    'app.service',
                    'ignored.service',
                    'sock.service',
                    'sock.socket',
                    'tick.service',
                    'tick.timer',
                    'worker@.service',
                ],
            )
            self.assertEqual(discovered['quadlets'], ['appnet.network', 'web.container'])
            self.assertEqual(discovered['dropin_dirs'], ['app.service.d'])

            selected = sd.select_active_units(
                discovered,
                {'auto_load': {}, 'exclude': ['ignored.service']},
            )
            self.assertNotIn('ignored.service', selected['link_units'])
            self.assertIn('worker@.service', selected['link_units'])
            self.assertIn('tick.service', selected['link_units'])
            self.assertIn('sock.service', selected['link_units'])
            # Companion services and templates must NOT be eagerly started
            self.assertEqual(
                selected['start_units'],
                ['app.service', 'sock.socket', 'tick.timer', 'web.service'],
            )

    def test_select_explicit_units_without_auto_load(self):
        discovered = {
            'units': ['a.service', 'b.service'],
            'quadlets': ['web.container'],
            'dropin_dirs': [],
        }
        selected = sd.select_active_units(discovered, {'unit': ['b.service']})
        self.assertEqual(selected['start_units'], ['b.service'])
        self.assertEqual(selected['link_units'], ['a.service', 'b.service'])


class TestServiceDiskReconciler(unittest.TestCase):
    def test_is_vyos_router_activating_handles_type_simple(self):
        self.assertTrue(
            sd.is_vyos_router_activating(
                runner=lambda cmd: (0, 'ActiveState=activating\nSubState=start\n', '')
            )
        )
        self.assertTrue(
            sd.is_vyos_router_activating(
                runner=lambda cmd: (0, 'ActiveState=active\nSubState=running\n', '')
            )
        )
        self.assertFalse(
            sd.is_vyos_router_activating(
                runner=lambda cmd: (0, 'ActiveState=active\nSubState=exited\n', '')
            )
        )
        self.assertFalse(
            sd.is_vyos_router_activating(
                runner=lambda cmd: (1, '', 'error')
            )
        )

    def test_reconcile_skips_lib_systemd_conflicts_and_defers_during_boot(self):
        with tempfile.TemporaryDirectory() as root:
            srv_systemd = os.path.join(root, 'srv', 'systemd')
            run_systemd = os.path.join(root, 'run', 'systemd', 'system')
            run_quadlet = os.path.join(root, 'run', 'containers', 'systemd')
            lib_systemd = os.path.join(root, 'lib', 'systemd', 'system')
            state_file = os.path.join(root, 'run', 'state.json')
            for d in (srv_systemd, run_systemd, run_quadlet, lib_systemd):
                os.makedirs(d, exist_ok=True)

            Path(srv_systemd, 'demo.service').write_text('[Unit]\n', encoding='utf-8')
            Path(srv_systemd, 'early.service').write_text('[Unit]\n', encoding='utf-8')
            Path(srv_systemd, 'ssh.service').write_text('[Unit]\n', encoding='utf-8')
            Path(srv_systemd, 'web.container').write_text('[Container]\n', encoding='utf-8')
            Path(lib_systemd, 'ssh.service').write_text('[Unit]\n', encoding='utf-8')

            calls: list[list[str]] = []
            warnings: list[str] = []

            def fake_run(cmd):
                calls.append(cmd)
                return 0, '', ''

            res = sd.reconcile_systemd_units(
                {'auto_load': {}, 'before_router': ['early.service']},
                start_now=True,
                no_block=False,
                systemd_dir=srv_systemd,
                runtime_systemd_dir=run_systemd,
                runtime_quadlet_dir=run_quadlet,
                lib_systemd_dir=lib_systemd,
                state_file=state_file,
                runner=fake_run,
                warn_fn=warnings.append,
                is_activating_fn=lambda: True,
            )

            self.assertEqual(res['started_units'], ['early.service'])
            self.assertEqual(res['deferred_units'], ['demo.service', 'web.service'])
            self.assertTrue(any('ssh.service' in w for w in warnings))
            self.assertFalse(os.path.lexists(os.path.join(run_systemd, 'ssh.service')))
            self.assertTrue(os.path.islink(os.path.join(run_systemd, 'demo.service')))
            self.assertTrue(os.path.islink(os.path.join(run_quadlet, 'web.container')))

            demo_dropin = Path(run_systemd, 'demo.service.d', sd.DROPIN_FILENAME).read_text(
                encoding='utf-8'
            )
            self.assertIn('After=srv.mount vyos-router.service network-online.target', demo_dropin)
            early_dropin = Path(run_systemd, 'early.service.d', sd.DROPIN_FILENAME).read_text(
                encoding='utf-8'
            )
            self.assertIn('After=srv.mount\n', early_dropin)

            # Teardown cleans all managed links, drop-ins, and state
            sd.teardown_service_disk(
                runtime_systemd_dir=run_systemd,
                runtime_quadlet_dir=run_quadlet,
                state_file=state_file,
                runner=fake_run,
            )
            self.assertFalse(os.path.lexists(os.path.join(run_systemd, 'demo.service')))
            self.assertFalse(os.path.lexists(os.path.join(run_quadlet, 'web.container')))
            self.assertFalse(os.path.exists(state_file))
            self.assertIn(['systemctl', 'stop', 'srv.mount'], calls)


class TestServiceDiskTemplatesAndInstaller(unittest.TestCase):
    def test_container_templates_render_graphroot_and_requires_mounts_for(self):
        try:
            from jinja2 import Environment
        except (ImportError, PermissionError):
            self.skipTest('jinja2 not available in this environment')

        env = Environment()
        env.tests['vyos_defined'] = lambda v: v is not None

        storage_tmpl = Path('data/templates/container/storage.conf.j2').read_text(encoding='utf-8')
        rendered_storage = env.from_string(storage_tmpl).render(graphroot='/srv/containers')
        self.assertIn('graphroot = "/srv/containers"', rendered_storage)

        quadlet_tmpl = Path('data/templates/container/quadlet-unit.j2').read_text(encoding='utf-8')
        rendered_quadlet = env.from_string(quadlet_tmpl).render(
            name='demo',
            requires_mounts_for=['/srv'],
            opts=['Image=alpine'],
            restart='always',
        )
        self.assertIn('RequiresMountsFor=/srv', rendered_quadlet)

    def test_configure_service_disk_configtree(self):
        try:
            from vyos.configtree import ConfigTree
        except (ImportError, OSError, PermissionError):
            self.skipTest('vyos.configtree (libvyosconfig) not available in this environment')

        uuid = '12345678-abcd-ef01-2345-6789abcdef01'
        with tempfile.NamedTemporaryFile('w+', suffix='.boot', delete=False, encoding='utf-8') as tmp:
            tmp_path = tmp.name
            tmp.write('system {\n    host-name vyos\n}\n')
        try:
            tree = ConfigTree(Path(tmp_path).read_text(encoding='utf-8'))
            base = ['system', 'storage', 'service-disk']
            tree.set(base + ['uuid'], value=uuid, replace=True)
            tree.set(base + ['fs-type'], value='ext4', replace=True)
            tree.set(base + ['systemd', 'auto-load'])
            tree.set(base + ['container-storage'])
            tree.set(base + ['coredump-storage'])
            Path(tmp_path).write_text(tree.to_string(), encoding='utf-8')

            parsed = sd.parse_service_disk_from_configtree(tmp_path)
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed['uuid'], uuid)
            self.assertEqual(parsed['fs_type'], 'ext4')
            self.assertIn('container_storage', parsed)
            self.assertIn('coredump_storage', parsed)
            self.assertIn('auto_load', parsed['systemd'])
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)


class TestCoredumpIntegration(unittest.TestCase):
    def test_render_coredump_mount_unit(self):
        rendered = sd.render_coredump_mount_unit()
        self.assertIn('Requires=srv.mount', rendered)
        self.assertIn('After=srv.mount', rendered)
        self.assertIn('What=/srv/coredump', rendered)
        self.assertIn('Where=/var/lib/systemd/coredump', rendered)
        self.assertIn('Type=none', rendered)
        self.assertIn('Options=bind', rendered)

    def test_sync_coredump_mount_and_teardown_order(self):
        with tempfile.TemporaryDirectory() as root:
            run_systemd = os.path.join(root, 'run', 'systemd', 'system')
            src_dir = os.path.join(root, 'srv', 'coredump')
            dst_dir = os.path.join(root, 'var', 'lib', 'systemd', 'coredump')
            state_file = os.path.join(root, 'run', 'state.json')
            os.makedirs(run_systemd, exist_ok=True)
            calls: list[list[str]] = []

            def fake_run(cmd):
                calls.append(cmd)
                return 0, '', ''

            with patch('vyos.service_disk.is_path_mounted', side_effect=lambda p: p == sd.SERVICE_DISK_MOUNTPOINT):
                sd.sync_coredump_storage_mount(
                    True,
                    runtime_systemd_dir=run_systemd,
                    source_dir=src_dir,
                    coredump_dir=dst_dir,
                    runner=fake_run,
                )
            unit_path = os.path.join(run_systemd, sd.COREDUMP_MOUNT_UNIT)
            self.assertTrue(os.path.isfile(unit_path))
            self.assertIn(['systemctl', 'start', sd.COREDUMP_MOUNT_UNIT], calls)

            calls.clear()
            sd.teardown_service_disk(
                runtime_systemd_dir=run_systemd,
                state_file=state_file,
                runner=fake_run,
            )
            stop_coredump = calls.index(['systemctl', 'stop', sd.COREDUMP_MOUNT_UNIT])
            stop_srv = calls.index(['systemctl', 'stop', sd.SERVICE_DISK_MOUNT_UNIT])
            self.assertLess(stop_coredump, stop_srv)
            self.assertFalse(os.path.exists(unit_path))

    def test_coredump_static_configs(self):
        sysctl_text = Path('src/etc/sysctl.d/30-vyos-router.conf').read_text(encoding='utf-8')
        self.assertIn('fs.suid_dumpable=2', sysctl_text)
        self.assertNotIn('kernel.core_pattern=/var/core/', sysctl_text)

        system_conf = Path('src/etc/systemd/system.conf.d/10-vyos-coredump.conf').read_text(encoding='utf-8')
        self.assertIn('DefaultLimitCORE=infinity', system_conf)

        coredump_conf = Path('src/etc/systemd/coredump.conf.d/10-vyos.conf').read_text(encoding='utf-8')
        self.assertIn('Compress=yes', coredump_conf)
        self.assertIn('MaxUse=512M', coredump_conf)


if __name__ == '__main__':
    unittest.main()
