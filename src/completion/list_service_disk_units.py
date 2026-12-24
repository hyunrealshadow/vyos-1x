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

"""Tab-completion helper for service-disk managed systemd units."""

from vyos.service_disk import SERVICE_DISK_MOUNTPOINT
from vyos.service_disk import SERVICE_DISK_SYSTEMD_DIR
from vyos.service_disk import discover_srv_systemd_files
from vyos.service_disk import is_path_mounted
from vyos.service_disk import is_template_unit
from vyos.service_disk import load_state


def main() -> None:
    state = load_state()
    units = set(state.get('start_units') or []) | set(state.get('link_units') or [])
    if is_path_mounted(SERVICE_DISK_MOUNTPOINT):
        discovered = discover_srv_systemd_files(SERVICE_DISK_SYSTEMD_DIR)
        units.update(discovered.get('units') or [])
    concrete = sorted(u for u in units if not is_template_unit(u))
    if concrete:
        print(' '.join(concrete))


if __name__ == '__main__':
    main()
