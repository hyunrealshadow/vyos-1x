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

"""Operational mode commands for show ipv6 pool."""

import sys
import typing

from tabulate import tabulate

import vyos.opmode
from vyos.ipv6_pool import INFINITY_LIFETIME
from vyos.ipv6_pool import STATE_FILE
from vyos.ipv6_pool import notify_poold
from vyos.ipv6_pool import read_json_file


def _load_state() -> dict:
    resp = notify_poold('get_state', {})
    if resp and resp.get('ok') and isinstance(resp.get('state'), dict):
        return resp['state']
    return read_json_file(STATE_FILE, default={})


def _fmt_lifetime(seconds: typing.Optional[int]) -> str:
    if seconds is None:
        return '-'
    if seconds >= INFINITY_LIFETIME:
        return 'infinity'
    return f'{int(seconds)}s'


def show_pools(raw: bool, name: typing.Optional[str] = None):
    state = _load_state()
    pools = state.get('pools') or {}
    if name:
        if name not in pools:
            raise vyos.opmode.UnconfiguredObject(f'IPv6 pool "{name}" does not exist')
        pools = {name: pools[name]}

    if raw:
        return pools

    rows = []
    for pool_name, pdata in sorted(pools.items()):
        spec = pdata.get('spec') or {}
        default_plen = spec.get('default_prefix_length', 64)
        used_count = pdata.get('active_used_count', 0)
        prefixes = pdata.get('prefixes') or []
        if not prefixes:
            rows.append([pool_name, '-', '-', f'/{default_plen}', 'empty', '-', '-', used_count])
            continue
        for pfx in prefixes:
            status = 'deprecated' if pfx.get('deprecated') else 'active'
            valid = _fmt_lifetime(pfx.get('remaining_valid'))
            pref = _fmt_lifetime(pfx.get('remaining_preferred'))
            if pfx.get('deprecated'):
                valid = f"{pfx.get('deprecate_remaining', 0)}s (grace)"
            rows.append([
                pool_name,
                pfx.get('prefix', '-'),
                pfx.get('source', '-'),
                f'/{default_plen}',
                status,
                pref,
                valid,
                used_count,
            ])

    if not rows:
        return 'No IPv6 pools active.'

    headers = ['Pool', 'Prefix', 'Source', 'Split', 'State', 'Preferred', 'Valid', 'Used']
    return tabulate(rows, headers=headers, numalign='left')


def show_used(raw: bool, name: typing.Optional[str] = None):
    state = _load_state()
    allocations = state.get('allocations') or []
    if name:
        allocations = [a for a in allocations if a.get('pool_name') == name]

    if raw:
        return allocations

    if not allocations:
        return 'No IPv6 pool allocations.'

    rows = []
    for item in allocations:
        status = 'deprecated' if item.get('deprecated') else 'active'
        rows.append([
            item.get('pool_name', '-'),
            item.get('subnet_id', '-'),
            item.get('subnet', '-'),
            item.get('address') or '-',
            item.get('interface') or item.get('consumer_id', '-'),
            item.get('kind', '-'),
            status,
            _fmt_lifetime(item.get('preferred_lifetime')),
            _fmt_lifetime(item.get('valid_lifetime')),
        ])

    headers = ['Pool', 'Slot', 'Subnet', 'Address', 'Interface', 'Kind', 'State', 'Preferred', 'Valid']
    return tabulate(rows, headers=headers, numalign='left')


if __name__ == '__main__':
    try:
        res = vyos.opmode.run(sys.modules[__name__])
        if res:
            print(res)
    except (ValueError, vyos.opmode.Error) as err:
        print(err)
        sys.exit(1)
