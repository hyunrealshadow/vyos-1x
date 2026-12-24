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

"""Operational-mode commands for VyOS service disk (/srv)."""

import shutil
import subprocess
import sys

from tabulate import tabulate

import vyos.opmode
from vyos.configquery import ConfigTreeQuery
from vyos.service_disk import SERVICE_DISK_COREDUMP_DIR
from vyos.service_disk import SERVICE_DISK_MOUNTPOINT
from vyos.service_disk import SERVICE_DISK_SYSTEMD_DIR
from vyos.service_disk import SYSTEMD_COREDUMP_DIR
from vyos.service_disk import discover_srv_systemd_files
from vyos.service_disk import get_active_podman_storage_dir
from vyos.service_disk import get_mount_source
from vyos.service_disk import is_path_mounted
from vyos.service_disk import load_state
from vyos.service_disk import reconcile_systemd_units


def _human_bytes(num: int) -> str:
    value = float(num)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if value < 1024.0 or unit == 'TiB':
            return f'{value:.1f} {unit}' if unit != 'B' else f'{int(value)} B'
        value /= 1024.0
    return f'{num} B'


def _unit_state(unit_name: str) -> tuple[str, str]:
    try:
        proc = subprocess.run(
            ['systemctl', 'show', unit_name, '-p', 'ActiveState,SubState', '--no-pager'],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return 'unknown', 'unknown'
    active = 'unknown'
    sub = 'unknown'
    for line in (proc.stdout or '').splitlines():
        if line.startswith('ActiveState='):
            active = line.split('=', 1)[1].strip() or 'unknown'
        elif line.startswith('SubState='):
            sub = line.split('=', 1)[1].strip() or 'unknown'
    return active, sub


def _mount_fstype(mountpoint: str = SERVICE_DISK_MOUNTPOINT) -> str | None:
    try:
        proc = subprocess.run(
            ['findmnt', '-n', '-o', 'FSTYPE', '--mountpoint', mountpoint],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            val = (proc.stdout or '').strip()
            return val or None
    except OSError:
        pass
    return None


def _get_status_data() -> dict:
    state = load_state()
    mounted = is_path_mounted(SERVICE_DISK_MOUNTPOINT)
    device = get_mount_source(SERVICE_DISK_MOUNTPOINT) if mounted else state.get('resolved_device')
    fstype = _mount_fstype(SERVICE_DISK_MOUNTPOINT) if mounted else state.get('fs_type')

    usage = None
    if mounted:
        try:
            du = shutil.disk_usage(SERVICE_DISK_MOUNTPOINT)
            pct = int(round((du.used / du.total) * 100)) if du.total > 0 else 0
            usage = {
                'total': du.total,
                'used': du.used,
                'free': du.free,
                'use_percentage': pct,
            }
        except OSError:
            usage = None

    managed_start = list(state.get('start_units') or [])
    managed_links = set(state.get('link_units') or [])
    discovered = discover_srv_systemd_files(SERVICE_DISK_SYSTEMD_DIR) if mounted else {
        'units': [], 'quadlets': [], 'dropin_dirs': []
    }

    unit_names = sorted(set(managed_start) | managed_links | set(discovered.get('units') or []))
    units = []
    for name in unit_names:
        active, sub = _unit_state(name)
        units.append({
            'unit': name,
            'managed': name in managed_start,
            'linked': name in managed_links,
            'active_state': active,
            'sub_state': sub,
        })

    return {
        'source': state.get('source'),
        'resolved_device': device,
        'mountpoint': SERVICE_DISK_MOUNTPOINT,
        'mounted': mounted,
        'fs_type': fstype,
        'container_storage': bool(state.get('container_storage')),
        'podman_graphroot': get_active_podman_storage_dir(),
        'coredump_storage': bool(state.get('coredump_storage')),
        'coredump_dir': (
            SERVICE_DISK_COREDUMP_DIR
            if state.get('coredump_storage') and is_path_mounted(SYSTEMD_COREDUMP_DIR)
            else SYSTEMD_COREDUMP_DIR
        ),
        'usage': usage,
        'units': units,
        'quadlets': list(state.get('link_quadlets') or []),
    }


def show(raw: bool):
    data = _get_status_data()
    if raw:
        return data

    if not data['source'] and not data['mounted']:
        return 'Service disk is not configured.'

    lines = [
        f"Source:           {data['source'] or '-'}",
        f"Device:           {data['resolved_device'] or '-'}",
        f"Mountpoint:       {data['mountpoint']}",
        f"Mounted:          {'yes' if data['mounted'] else 'no'}",
        f"Filesystem:       {data['fs_type'] or '-'}",
        f"Podman graphroot: {data['podman_graphroot']}",
        f"Coredump dir:     {data['coredump_dir']}",
    ]
    if data['usage']:
        u = data['usage']
        lines.append(
            f"Space:            {_human_bytes(u['used'])} / {_human_bytes(u['total'])} "
            f"({u['use_percentage']}% used, {_human_bytes(u['free'])} free)"
        )

    if data['quadlets']:
        lines.append(f"Quadlets:         {', '.join(data['quadlets'])}")

    if data['units']:
        rows = [
            [
                u['unit'],
                'yes' if u['linked'] else 'no',
                'yes' if u['managed'] else 'no',
                f"{u['active_state']} ({u['sub_state']})",
            ]
            for u in data['units']
        ]
        lines.append('')
        lines.append(tabulate(rows, headers=['Unit', 'Linked', 'Started', 'State']))
    else:
        lines.append('')
        lines.append('No units found in /srv/systemd.')

    return '\n'.join(lines)


def restart_systemd():
    conf = ConfigTreeQuery()
    base = ['system', 'storage', 'service-disk']
    if not conf.exists(base):
        raise vyos.opmode.DataUnavailable('Service disk is not configured.')
    if not is_path_mounted(SERVICE_DISK_MOUNTPOINT):
        raise vyos.opmode.DataUnavailable(f'{SERVICE_DISK_MOUNTPOINT} is not mounted.')

    systemd_cfg = conf.get_config_dict(
        base + ['systemd'],
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
        with_recursive_defaults=True,
    ) if conf.exists(base + ['systemd']) else {}

    res = reconcile_systemd_units(systemd_cfg, start_now=True)
    lines = [
        f"Linked units:    {len(res['link_units'])}",
        f"Linked quadlets: {len(res['link_quadlets'])}",
        f"Started units:   {', '.join(res['started_units']) or 'none'}",
    ]
    if res['removed_units']:
        lines.append(f"Stopped units:   {', '.join(res['removed_units'])}")
    return '\n'.join(lines)


def restart_unit(unit: str):
    state = load_state()
    managed = set(state.get('start_units') or []) | set(state.get('link_units') or [])
    if unit not in managed:
        raise vyos.opmode.IncorrectValue(
            f'Unit "{unit}" is not managed by service-disk.'
        )

    proc = subprocess.run(
        ['systemctl', 'restart', unit],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or '').strip()
        raise vyos.opmode.InternalError(f'Failed to restart "{unit}": {err}')

    active, sub = _unit_state(unit)
    return f'Restarted {unit}: {active} ({sub})'


if __name__ == '__main__':
    try:
        res = vyos.opmode.run(sys.modules[__name__])
        if res:
            print(res)
    except (ValueError, vyos.opmode.Error) as e:
        print(e)
        sys.exit(1)
