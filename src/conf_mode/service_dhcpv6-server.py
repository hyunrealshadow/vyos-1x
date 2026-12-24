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

import os

from sys import exit
from sys import argv

from ipaddress import ip_address
from ipaddress import ip_network

from vyos.base import Warning
from vyos.config import Config
from vyos.ipv6_pool import STATE_FILE
from vyos.ipv6_pool import expand_kea6_config
from vyos.ipv6_pool import has_kea6_from_pool
from vyos.ipv6_pool import notify_poold_reload
from vyos.ipv6_pool import parse_suffix_and_prefixlen
from vyos.ipv6_pool import read_json_file
from vyos.kea import kea_fix_data_dir
from vyos.kea import kea_get_sibling_ddns
from vyos.kea import kea_merge_ddns_configs
from vyos.kea import kea_test_config
from vyos.kea import kea_verify_ddns_config
from vyos.template import render
from vyos.utils.process import call
from vyos.utils.file import write_file
from vyos.utils.dict import dict_search
from vyos.utils.network import is_subnet_connected
from vyos import ConfigError
from vyos import airbag

airbag.enable()


config_file = ''
config_file_d2 = ''
ctrl_socket = ''
lease_file = ''

user_group = '_kea'


def _override_for_vrf(vrf_name):
    """
    This function is intended to override some of the global vars
    """
    global ctrl_socket, config_file, config_file_d2, lease_file

    config_file = f'/run/kea/kea-{vrf_name}-dhcp6.conf'
    config_file_d2 = f'/run/kea/kea-{vrf_name}-dhcp-ddns.conf'
    ctrl_socket = f'/run/kea/dhcp6-{vrf_name}-ctrl-socket'
    lease_file = f'/config/dhcp/dhcp6-{vrf_name}-leases.csv'


def _reset_vars():
    """
    This function is intended to reset global vars when vrf is not enabled
    """
    global ctrl_socket, config_file, config_file_d2, lease_file

    config_file = '/run/kea/kea-dhcp6.conf'
    config_file_d2 = '/run/kea/kea-dhcp-ddns.conf'
    ctrl_socket = '/run/kea/dhcp6-ctrl-socket'
    lease_file = '/config/dhcp/dhcp6-leases.csv'


def get_config(config=None):
    if config:
        conf = config
    else:
        conf = Config()

    # if running in vrf, set base differently
    if argv and len(argv) > 1:
        vrf_name = argv[1]
        base = ['vrf', 'name', vrf_name, 'service', 'dhcpv6-server']

        # vrf is defined, override other vars aswell
        _override_for_vrf(vrf_name)
    else:
        base = ['service', 'dhcpv6-server']

        # vrf is not defined reset vars
        _reset_vars()
    vrf_name = argv[1] if (argv and len(argv) > 1) else None
    sibling_ddns, sibling_log_level = kea_get_sibling_ddns(
        conf, 'dhcp-server', vrf_name
    )
    if not conf.exists(base):
        if sibling_ddns is None:
            return None
        deleted = {
            '_deleted': True,
            '_sibling_ddns': sibling_ddns,
            '_sibling_log_level': sibling_log_level,
        }
        if vrf_name:
            deleted['vrf_context'] = vrf_name
        return deleted

    dhcpv6 = conf.get_config_dict(
        base,
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
        with_recursive_defaults=True,
    )

    # add vrf context if present
    if vrf_name:
        dhcpv6['vrf_context'] = vrf_name

    dhcpv6['_sibling_ddns'] = sibling_ddns
    dhcpv6['_sibling_log_level'] = sibling_log_level

    return dhcpv6

def verify(dhcpv6):
    # bail out early - looks like removal from running config
    if not dhcpv6 or dhcpv6.get('_deleted') or 'disable' in dhcpv6:
        return None

    # If DHCP is enabled we need one share-network
    if 'shared_network_name' not in dhcpv6:
        raise ConfigError('No DHCPv6 shared networks configured. At least '\
                          'one DHCPv6 shared network must be configured.')

    # Inspect shared-network/subnet and dynamic from-pool entries
    subnets = []
    subnet_ids = []
    listen_ok = False
    has_dynamic_pool = False
    for network, network_config in dhcpv6['shared_network_name'].items():
        # A shared-network requires a static subnet or dynamic from-pool definition
        if 'subnet' not in network_config and 'from_pool' not in network_config:
            raise ConfigError(f'No DHCPv6 lease subnets configured for "{network}". '\
                              'At least one lease subnet or from-pool must be configured for '\
                              'each shared network!')

        for pool_name, fp_config in network_config.get('from_pool', {}).items():
            if 'subnet_id' not in fp_config:
                raise ConfigError(
                    f'Unique subnet ID not specified for from-pool "{pool_name}" in "{network}"'
                )
            if fp_config['subnet_id'] in subnet_ids:
                raise ConfigError(
                    f'Subnet ID for from-pool "{pool_name}" in "{network}" is not unique'
                )
            subnet_ids.append(fp_config['subnet_id'])

            if 'interface' not in fp_config and 'pool_subnet_id' not in fp_config:
                raise ConfigError(
                    f'from-pool "{pool_name}" in "{network}" requires either "interface" or "pool-subnet-id"'
                )

            if 'range' in fp_config:
                for num, range_config in fp_config['range'].items():
                    if 'start' not in range_config or 'stop' not in range_config:
                        raise ConfigError(
                            f'Range "{num}" in from-pool "{pool_name}" requires both start and stop suffixes!'
                        )
                    try:
                        start_int, _ = parse_suffix_and_prefixlen(range_config['start'], 64)
                        stop_int, _ = parse_suffix_and_prefixlen(range_config['stop'], 64)
                    except ValueError as err:
                        raise ConfigError(
                            f'Invalid suffix in range "{num}" of from-pool "{pool_name}": {err}'
                        )
                    if start_int > stop_int:
                        raise ConfigError(
                            f'Range stop suffix "{range_config["stop"]}" must be >= start suffix "{range_config["start"]}"'
                        )

            if 'prefix_delegation' in fp_config:
                pd_cfg = fp_config['prefix_delegation']
                if 'prefix_length' not in pd_cfg or 'delegated_length' not in pd_cfg:
                    raise ConfigError(
                        f'prefix-delegation in from-pool "{pool_name}" requires both prefix-length and delegated-length'
                    )
                if int(pd_cfg['prefix_length']) > int(pd_cfg['delegated_length']):
                    raise ConfigError(
                        f'prefix-delegation prefix-length in from-pool "{pool_name}" must be <= delegated-length'
                    )

            if 'static_mapping' in fp_config:
                for mapping, mapping_config in fp_config['static_mapping'].items():
                    if 'disable' in mapping_config:
                        continue
                    if 'mac' in mapping_config and 'duid' in mapping_config:
                        raise ConfigError(
                            f'Only one of MAC address or DUID may be set for static mapping "{mapping}" '
                            f'in from-pool "{pool_name}"!'
                        )
                    if 'suffix' in mapping_config:
                        if 'mac' not in mapping_config and 'duid' not in mapping_config:
                            raise ConfigError(
                                f'Either MAC address or DUID is required for static mapping "{mapping}" '
                                f'in from-pool "{pool_name}"!'
                            )
                        raw_suffixes = mapping_config['suffix']
                        suffix_list = [raw_suffixes] if isinstance(raw_suffixes, str) else list(raw_suffixes)
                        for sfx in suffix_list:
                            try:
                                parse_suffix_and_prefixlen(sfx, 64)
                            except ValueError as err:
                                raise ConfigError(
                                    f'Invalid suffix "{sfx}" in static mapping "{mapping}" '
                                    f'of from-pool "{pool_name}": {err}'
                                )

            if 'disable' not in network_config:
                has_dynamic_pool = True

        for subnet, subnet_config in network_config.get('subnet', {}).items():
            if 'subnet_id' not in subnet_config:
                raise ConfigError(f'Unique subnet ID not specified for subnet "{subnet}"')

            if subnet_config['subnet_id'] in subnet_ids:
                raise ConfigError(f'Subnet ID for subnet "{subnet}" is not unique')

            subnet_ids.append(subnet_config['subnet_id'])

            if 'range' in subnet_config:
                range6_start = []
                range6_stop = []

                for num, range_config in subnet_config['range'].items():
                    if 'start' in range_config:
                        start = range_config['start']

                        if 'stop' not in range_config:
                            raise ConfigError(f'Range stop address for start "{start}" is not defined!')
                        stop = range_config['stop']

                        # Start address must be inside network
                        if not ip_address(start) in ip_network(subnet):
                            raise ConfigError(f'Range start address "{start}" is not in subnet "{subnet}"!')

                        # Stop address must be inside network
                        if not ip_address(stop) in ip_network(subnet):
                             raise ConfigError(f'Range stop address "{stop}" is not in subnet "{subnet}"!')

                        # Stop address must be greater or equal to start address
                        if not ip_address(stop) >= ip_address(start):
                            raise ConfigError(f'Range stop address "{stop}" must be greater than or equal ' \
                                              f'to the range start address "{start}"!')

                        # DHCPv6 range start address must be unique - two ranges can't
                        # start with the same address - makes no sense
                        if start in range6_start:
                            raise ConfigError(f'Conflicting DHCPv6 lease range: '\
                                              f'Pool start address "{start}" defined multiple times!')

                        range6_start.append(start)

                        # DHCPv6 range stop address must be unique - two ranges can't
                        # end with the same address - makes no sense
                        if stop in range6_stop:
                            raise ConfigError(f'Conflicting DHCPv6 lease range: '\
                                              f'Pool stop address "{stop}" defined multiple times!')

                        range6_stop.append(stop)

                    if 'prefix' in range_config:
                        prefix = range_config['prefix']

                        if not ip_network(prefix).subnet_of(ip_network(subnet)):
                            raise ConfigError(f'Range prefix "{prefix}" is not in subnet "{subnet}"')

            # Prefix delegation sanity checks
            if 'prefix_delegation' in subnet_config:
                if 'prefix' not in subnet_config['prefix_delegation']:
                    raise ConfigError('prefix-delegation prefix not defined!')

                for prefix, prefix_config in subnet_config['prefix_delegation']['prefix'].items():
                    if 'delegated_length' not in prefix_config:
                        raise ConfigError(f'Delegated IPv6 prefix length for "{prefix}" '\
                                          f'must be configured')

                    if 'prefix_length' not in prefix_config:
                        raise ConfigError('Length of delegated IPv6 prefix must be configured')

                    prefix_len = prefix_config['prefix_length']
                    prefix_obj = None

                    if prefix_len > prefix_config['delegated_length']:
                        raise ConfigError('Length of delegated IPv6 prefix must be within parent prefix')

                    try:
                        prefix_obj = ip_network(f'{prefix}/{prefix_len}')
                    except ValueError:
                        raise ConfigError('Invalid prefix-length for delegated prefix')

                    if 'excluded_prefix' in prefix_config:
                        if 'excluded_prefix_length' not in prefix_config:
                            raise ConfigError('Length of excluded IPv6 prefix must be configured')

                        excluded_prefix = prefix_config['excluded_prefix']
                        excluded_len = prefix_config['excluded_prefix_length']
                        excluded_obj = ip_network(f'{excluded_prefix}/{excluded_len}')

                        if excluded_len <= prefix_config['delegated_length']:
                            raise ConfigError('Excluded IPv6 prefix must be smaller than delegated prefix')

                        if not excluded_obj.subnet_of(prefix_obj):
                            raise ConfigError(f'Excluded prefix "{excluded_prefix}" does not exist in the prefix')

            # A reservation may carry only a hostname and/or options, the
            # client then gets its address from the pool
            if 'static_mapping' in subnet_config:
                reserved_addresses = []
                reserved_prefixes = []
                for mapping, mapping_config in subnet_config['static_mapping'].items():
                    mapping_disabled = 'disable' in mapping_config

                    if 'ipv6_address' in mapping_config:
                        # Static address must be in subnet
                        for address in mapping_config['ipv6_address']:
                            if ip_address(address) not in ip_network(subnet):
                                raise ConfigError(f'static-mapping address for mapping "{mapping}" is not in subnet "{subnet}"!')
                            if mapping_disabled:
                                continue
                            if address in reserved_addresses:
                                raise ConfigError(f'Duplicate IPv6 address "{address}" in static-mapping "{mapping}" '
                                                  f'within shared-network "{network}", subnet "{subnet}"!')
                            reserved_addresses.append(address)

                    if 'ipv6_prefix' in mapping_config and not mapping_disabled:
                        for prefix in mapping_config['ipv6_prefix']:
                            if prefix in reserved_prefixes:
                                raise ConfigError(f'Duplicate IPv6 prefix "{prefix}" in static-mapping "{mapping}" '
                                                  f'within shared-network "{network}", subnet "{subnet}"!')
                            reserved_prefixes.append(prefix)

                    # Not rendered, so neither identifiers nor duplicates matter
                    if mapping_disabled:
                        continue

                    if 'mac' in mapping_config and 'duid' in mapping_config:
                        raise ConfigError('Only one of MAC address or Client identifier (DUID) may be set for '
                                          f'static mapping "{mapping}" within shared-network "{network}", subnet "{subnet}"!')

                    if 'mac' not in mapping_config and 'duid' not in mapping_config:
                        if 'ipv6_address' in mapping_config:
                            raise ConfigError('Either MAC address or Client identifier (DUID) is required for '
                                              f'static mapping "{mapping}" within shared-network "{network}", subnet "{subnet}"!')
                        # Accepted by earlier releases, the renderer skips it
                        Warning(f'Static mapping "{mapping}" within shared-network "{network}", subnet "{subnet}" '
                                'has neither MAC address nor Client identifier (DUID) and will be ignored!')

            if 'option' in subnet_config:
                if 'vendor_option' in subnet_config['option']:
                    if len(dict_search('option.vendor_option.cisco.tftp_server', subnet_config)) > 2:
                        raise ConfigError(f'No more than two Cisco tftp-servers should be defined for subnet "{subnet}"!')

            # Subnets must be unique
            if subnet in subnets:
                raise ConfigError(f'DHCPv6 subnets must be unique! Subnet {subnet} defined multiple times!')

            subnets.append(subnet)

            # DHCPv6 requires at least one configured address range or one static mapping
            # (FIXME: is not actually checked right now?)

            # There must be one subnet connected to a listen interface if network is not disabled.
            if 'disable' not in network_config:
                if is_subnet_connected(subnet):
                    listen_ok = True

                # DHCPv6 subnet must not overlap. ISC DHCP also complains about overlapping
                # subnets: "Warning: subnet 2001:db8::/32 overlaps subnet 2001:db8:1::/32"
                net = ip_network(subnet)
                for n in subnets:
                    net2 = ip_network(n)
                    if (net != net2):
                        if net.overlaps(net2):
                            raise ConfigError('DHCPv6 conflicting subnet ranges: {0} overlaps {1}'.format(net, net2))

    if not listen_ok and not has_dynamic_pool:
        raise ConfigError('None of the DHCPv6 subnets are connected to a subnet6 on '\
                          'this machine. At least one subnet6 must be connected such that '\
                          'DHCPv6 listens on an interface!')

    if 'dynamic_dns_update' in dhcpv6:
        sibling_ddns = dhcpv6.get('_sibling_ddns')
        sibling_keys = (sibling_ddns or {}).get('tsig_key', {}).keys()
        kea_verify_ddns_config(
            dhcpv6['dynamic_dns_update'], sibling_tsig_keys=sibling_keys
        )
        kea_merge_ddns_configs(dhcpv6['dynamic_dns_update'], sibling_ddns)

    return None

def _render_d2(ddns_cfg, log_level, vrf_name=None):
    d2_ctx = {
        'dynamic_dns_update': ddns_cfg,
        'log_level': log_level,
    }
    if vrf_name:
        d2_ctx['vrf_context'] = vrf_name
    render(
        config_file_d2,
        'dhcp-server/kea-dhcp-ddns.conf.j2',
        d2_ctx,
        user=user_group,
        group=user_group,
    )

def _reconcile_d2_without_dhcpv6(dhcpv6, vrf_name, ddns_service):
    sibling_ddns = dhcpv6.get('_sibling_ddns') if dhcpv6 else None
    sibling_log_level = dhcpv6.get('_sibling_log_level', 'info') if dhcpv6 else 'info'
    if sibling_ddns is not None:
        _render_d2(
            kea_merge_ddns_configs(sibling_ddns, None),
            sibling_log_level,
            vrf_name,
        )
        result, output = kea_test_config('kea-dhcp-ddns', config_file_d2)
        if not result:
            raise ConfigError(
                f'Unexpected error with Kea DDNS configuration:\n{output}'
            )
        call(f'systemctl restart {ddns_service}')
    else:
        call(f'systemctl stop {ddns_service}')
        if os.path.exists(config_file_d2):
            os.unlink(config_file_d2)

def generate(dhcpv6):
    # bail out early - looks like removal from running config
    if not dhcpv6 or dhcpv6.get('_deleted') or 'disable' in dhcpv6:
        return None

    pool_state = read_json_file(STATE_FILE, default={})
    expanded, resolved_count = expand_kea6_config(
        dhcpv6, pool_state, vrf=dhcpv6.get('vrf_context')
    )
    if resolved_count == 0 and has_kea6_from_pool(dhcpv6):
        return None

    expanded['lease_file'] = lease_file
    expanded['machine'] = os.uname().machine

    kea_fix_data_dir(os.path.dirname(lease_file), user=user_group)

    # Create lease file if necessary and let kea own it - 'kea-lfc' expects it that way
    if not os.path.exists(lease_file):
        write_file(lease_file, '', user=user_group, group='vyattacfg', mode=0o644)

    render(config_file, 'dhcp-server/kea-dhcp6.conf.j2', expanded, user=user_group, group=user_group)

    merged_d2 = kea_merge_ddns_configs(
        dhcpv6.get('dynamic_dns_update'), dhcpv6.get('_sibling_ddns')
    )
    if merged_d2 is not None:
        _render_d2(
            merged_d2,
            dhcpv6.get('log_level', 'info'),
            dhcpv6.get('vrf_context'),
        )

    return None

def apply(dhcpv6):
    # if running in vrf, set base differently
    vrf_name = argv[1] if (argv and len(argv) > 1) else None
    if vrf_name:
        service_name = f'isc-kea-dhcp6-server@{vrf_name}.service'
        ddns_service = f'isc-kea-dhcp-ddns-server@{vrf_name}.service'
    else:
        service_name = 'isc-kea-dhcp6-server.service'
        ddns_service = 'isc-kea-dhcp-ddns-server.service'

    # bail out early - looks like removal from running config
    if not dhcpv6 or dhcpv6.get('_deleted') or 'disable' in dhcpv6:
        # DHCP server is removed in the commit
        call(f'systemctl stop {service_name}')
        if os.path.exists(config_file):
            os.unlink(config_file)
        _reconcile_d2_without_dhcpv6(dhcpv6, vrf_name, ddns_service)
        notify_poold_reload()
        return None

    pool_state = read_json_file(STATE_FILE, default={})
    _, resolved_count = expand_kea6_config(
        dhcpv6, pool_state, vrf=dhcpv6.get('vrf_context')
    )
    if resolved_count == 0 and has_kea6_from_pool(dhcpv6):
        call(f'systemctl stop {service_name}')
        if os.path.exists(config_file):
            os.unlink(config_file)
        _reconcile_d2_without_dhcpv6(dhcpv6, vrf_name, ddns_service)
        notify_poold_reload()
        return None

    result, output = kea_test_config('kea-dhcp6', config_file)
    if not result:
        raise ConfigError(f'Unexpected error with Kea configuration:\n{output}')

    call(f'systemctl restart {service_name}')

    merged_d2 = kea_merge_ddns_configs(
        dhcpv6.get('dynamic_dns_update'), dhcpv6.get('_sibling_ddns')
    )
    if merged_d2 is not None:
        result, output = kea_test_config('kea-dhcp-ddns', config_file_d2)
        if not result:
            raise ConfigError(
                f'Unexpected error with Kea DDNS configuration:\n{output}'
            )
        call(f'systemctl restart {ddns_service}')
    else:
        call(f'systemctl stop {ddns_service}')
        if os.path.exists(config_file_d2):
            os.unlink(config_file_d2)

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
