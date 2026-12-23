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

"""conf_mode handler for system ipv6-pool."""

from ipaddress import IPv6Network
import os
from sys import exit

from vyos import ConfigError
from vyos import airbag
from vyos.config import Config
from vyos.ipv6_pool import notify_poold_reload
from vyos.utils.process import call
from vyos.utils.process import is_systemd_service_active

airbag.enable()

POOLD_SERVICE = 'vyos-ipv6-poold.service'


def get_config(config=None):
    conf = config if config else Config()
    pool_name = os.environ.get('VYOS_TAGNODE_VALUE')
    base = ['system', 'ipv6-pool']

    if pool_name:
        if not conf.exists(base + [pool_name]):
            return {'name': pool_name, 'deleted': True}
        data = conf.get_config_dict(
            base + [pool_name],
            key_mangling=('-', '_'),
            get_first_key=True,
            no_tag_node_value_mangle=True,
            with_recursive_defaults=True,
        )
        data['name'] = pool_name
        return data

    return conf.get_config_dict(
        base,
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
        with_recursive_defaults=True,
    )


def verify(pool):
    if not pool or pool.get('deleted'):
        return None

    name = pool.get('name', '')
    prefix_length = int(pool.get('prefix_length', 64))

    prefixes = pool.get('prefix') or []
    if isinstance(prefixes, str):
        prefixes = [prefixes]

    for pfx in prefixes:
        try:
            net = IPv6Network(pfx, strict=False)
        except ValueError as err:
            raise ConfigError(f'Invalid IPv6 prefix "{pfx}" in ipv6-pool "{name}": {err}')
        if net.prefixlen > prefix_length:
            raise ConfigError(
                f'Static prefix "{pfx}" in ipv6-pool "{name}" is smaller than '
                f'configured prefix-length /{prefix_length}'
            )

    return None


def generate(pool):
    return None


def apply(pool):
    if not is_systemd_service_active(POOLD_SERVICE):
        call(f'systemctl start {POOLD_SERVICE}')
    notify_poold_reload()
    return None


if __name__ == '__main__':
    try:
        c = get_config()
        verify(c)
        generate(c)
        apply(c)
    except ConfigError as e:
        print(e)
        exit(1)
