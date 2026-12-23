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

"""dhcpcd hook script forwarding DHCPv6-PD events to vyos-ipv6-poold and vyos-hostsd."""

import os
import subprocess
import sys
import syslog

from vyos.ipv6_pool import DHCPCD_PD_DIR
from vyos.ipv6_pool import notify_poold
from vyos.ipv6_pool import parse_dhcpcd_pd_env
from vyos.ipv6_pool import read_json_file


def _update_hostsd(ifname: str, dns_servers: list[str], domain_search: list[str], meta: dict) -> None:
    if meta.get('no_request_dns'):
        dns_servers = []
    if meta.get('no_request_domain_name'):
        domain_search = []
    if not dns_servers and not domain_search:
        return

    try:
        rc = subprocess.run(
            ['/usr/bin/systemctl', '-q', 'is-active', 'vyos-hostsd'],
            check=False,
        ).returncode
        if rc != 0:
            return
    except OSError:
        return

    client = '/usr/bin/vyos-hostsd-client'
    tag = f'dhcpv6-{ifname}'
    changed = False

    if domain_search:
        subprocess.run([client, '--delete-search-domains', '--tag', tag], check=False)
        subprocess.run([client, '--add-search-domains', *domain_search, '--tag', tag], check=False)
        changed = True

    if dns_servers:
        subprocess.run([client, '--delete-name-servers', '--tag', tag], check=False)
        subprocess.run([client, '--add-name-servers', *dns_servers, '--tag', tag], check=False)
        changed = True

    if changed:
        subprocess.run([client, '--apply'], check=False)


def main() -> int:
    syslog.openlog(ident='on-dhcpcd-pd-event', logoption=syslog.LOG_PID, facility=syslog.LOG_DAEMON)
    parsed = parse_dhcpcd_pd_env(dict(os.environ))
    ifname = parsed['interface']
    reason = parsed['reason']

    if not ifname or not reason:
        return 0

    meta_file = os.path.join(DHCPCD_PD_DIR, f'dhcpcd-pd.{ifname}.meta.json')
    meta = read_json_file(meta_file, default={})
    pd_map = meta.get('pd') or {}

    if reason.upper() in ('BOUND6', 'RENEW6', 'REBIND6', 'REBOOT6', 'INFORM6'):
        _update_hostsd(ifname, parsed['dns_servers'], parsed['domain_search'], meta)

    for ia_id, pd_meta in pd_map.items():
        pool_name = pd_meta.get('pool')
        if not pool_name:
            continue
        prefixes = parsed['pd_new'].get(str(ia_id))
        if prefixes is None and reason.upper() in ('EXPIRE6', 'RELEASE6', 'STOP6', 'NOCARRIER', 'DEPARTED'):
            prefixes = parsed['pd_old'].get(str(ia_id), [])
        elif prefixes is None:
            prefixes = []

        resp = notify_poold(
            'pd_event',
            {
                'pool': pool_name,
                'source': f'{ifname}:pd{ia_id}',
                'reason': reason,
                'prefixes': prefixes,
                'vrf': meta.get('vrf'),
                'pool_prefix_length': pd_meta.get('pool_prefix_length', 64),
            },
        )
        if resp is None:
            syslog.syslog(
                syslog.LOG_WARNING,
                f'vyos-ipv6-poold unavailable for {ifname}:pd{ia_id} reason={reason}',
            )
        elif not resp.get('ok'):
            syslog.syslog(
                syslog.LOG_ERR,
                f'vyos-ipv6-poold rejected {ifname}:pd{ia_id}: {resp.get("error")}',
            )

    return 0


if __name__ == '__main__':
    sys.exit(main())
