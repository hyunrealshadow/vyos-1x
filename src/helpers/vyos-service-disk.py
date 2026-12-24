#!/usr/bin/env python3
#
# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 2 or later as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""Boot helper for VyOS service disk (/srv)."""

from argparse import ArgumentParser
import sys

from vyos.service_disk import SERVICE_DISK_MOUNTPOINT
from vyos.service_disk import is_path_mounted
from vyos.service_disk import load_state
from vyos.service_disk import parse_service_disk_from_configtree
from vyos.service_disk import reconcile_mount
from vyos.service_disk import reconcile_systemd_units
from vyos.service_disk import sync_container_storage_conf
from vyos.service_disk import sync_coredump_storage_mount
from vyos.service_disk import validate_service_disk_config


def boot_mount(config_file: str) -> int:
    cfg = parse_service_disk_from_configtree(config_file)
    if not cfg:
        return 0
    try:
        validate_service_disk_config(cfg)
    except ValueError as err:
        print(f'WARNING: Invalid service-disk config: {err}', file=sys.stderr)
        return 0

    mount_res = reconcile_mount(cfg)
    mounted = bool(mount_res.get('mounted'))
    sync_container_storage_conf('container_storage' in cfg and mounted)
    sync_coredump_storage_mount('coredump_storage' in cfg and mounted)
    return 0


def start_units(config_file: str | None = None) -> int:
    if not is_path_mounted(SERVICE_DISK_MOUNTPOINT):
        return 0

    cfg = parse_service_disk_from_configtree(config_file) if config_file else None
    if cfg:
        systemd_cfg = cfg.get('systemd') or {}
    else:
        state = load_state()
        systemd_cfg = {
            'unit': state.get('start_units') or [],
            'before_router': state.get('before_router') or [],
        }

    if not systemd_cfg:
        return 0

    reconcile_systemd_units(systemd_cfg, start_now=True, no_block=True)
    return 0


def main() -> int:
    parser = ArgumentParser(description='VyOS service-disk boot helper')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        '--boot-mount',
        metavar='CONFIG_FILE',
        help='Pre-mount /srv and sync container storage.conf from config.boot',
    )
    group.add_argument(
        '--start-units',
        nargs='?',
        const='',
        metavar='CONFIG_FILE',
        help='Start deferred /srv/systemd units after vyos-router finishes',
    )
    args = parser.parse_args()

    if args.boot_mount is not None:
        return boot_mount(args.boot_mount)
    if args.start_units is not None:
        return start_units(args.start_units or None)
    return 0


if __name__ == '__main__':
    sys.exit(main())
