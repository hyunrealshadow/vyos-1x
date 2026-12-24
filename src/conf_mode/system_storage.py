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

"""conf_mode handler for system storage service-disk."""

from sys import exit

from vyos import ConfigError
from vyos import airbag
from vyos.config import Config
from vyos.service_disk import reconcile_mount
from vyos.service_disk import reconcile_systemd_units
from vyos.service_disk import sync_container_storage_conf
from vyos.service_disk import sync_coredump_storage_mount
from vyos.service_disk import teardown_service_disk
from vyos.service_disk import validate_service_disk_config

airbag.enable()


def get_config(config=None):
    conf = config if config else Config()
    base = ['system', 'storage', 'service-disk']
    if not conf.exists(base):
        return {}
    return conf.get_config_dict(
        base,
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
        with_recursive_defaults=True,
    )


def verify(cfg):
    if not cfg:
        return None
    try:
        validate_service_disk_config(cfg)
    except ValueError as err:
        raise ConfigError(str(err)) from err
    return None


def generate(cfg):
    del cfg
    return None


def apply(cfg):
    if not cfg:
        teardown_service_disk()
        sync_container_storage_conf(False)
        return None

    mount_res = reconcile_mount(cfg)
    mounted = bool(mount_res.get('mounted'))
    sync_container_storage_conf('container_storage' in cfg and mounted)
    sync_coredump_storage_mount('coredump_storage' in cfg and mounted)

    if mounted:
        reconcile_systemd_units(cfg.get('systemd') or {}, start_now=True)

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
