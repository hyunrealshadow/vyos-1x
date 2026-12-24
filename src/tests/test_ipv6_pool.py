# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This library is free software; you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as
# published by the Free Software Foundation; either version 2.1 of the
# License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library.  If not, see <http://www.gnu.org/licenses/>.

from ipaddress import IPv6Network
import os
import unittest

from vyos.ipv6_pool import AllocationRequest
from vyos.ipv6_pool import INFINITY_LIFETIME
from vyos.ipv6_pool import PoolSpec
from vyos.ipv6_pool import PoolStateMachine
from vyos.ipv6_pool import SystemApplier
from vyos.ipv6_pool import allocate_subnets
from vyos.ipv6_pool import build_nft_pool_group_commands
from vyos.ipv6_pool import compose_ipv6_address
from vyos.ipv6_pool import expand_kea6_config
from vyos.ipv6_pool import expand_router_advert_config
from vyos.ipv6_pool import has_kea6_from_pool
from vyos.ipv6_pool import has_router_advert_from_pool
from vyos.ipv6_pool import parse_dhcpcd_pd_env
from vyos.ipv6_pool import parse_suffix_and_prefixlen
from vyos.ipv6_pool import populate_firewall_pool_groups
from vyos.ipv6_pool import resolve_firewall_pool_group_elements
from vyos.ipv6_pool import uses_dhcpv6_pool

try:
    import jinja2
except (ImportError, OSError):
    jinja2 = None


class TestIPv6PoolHelpers(unittest.TestCase):
    def test_parse_suffix_and_prefixlen_valid(self):
        self.assertEqual(parse_suffix_and_prefixlen('::1/64'), (1, 64))
        self.assertEqual(parse_suffix_and_prefixlen('::1', default_prefix_len=64), (1, 64))
        self.assertEqual(parse_suffix_and_prefixlen('::cafe:1/64'), (0xCAFE0001, 64))
        self.assertEqual(parse_suffix_and_prefixlen('::/64'), (0, 64))
        self.assertEqual(parse_suffix_and_prefixlen('::2/62'), (2, 62))

    def test_parse_suffix_and_prefixlen_invalid(self):
        with self.assertRaises(ValueError):
            parse_suffix_and_prefixlen('2001:db8::1/64')
        with self.assertRaises(ValueError):
            parse_suffix_and_prefixlen('::1/31')
        with self.assertRaises(ValueError):
            parse_suffix_and_prefixlen('::1/abc')

    def test_compose_ipv6_address_suffix_and_eui64(self):
        subnet = IPv6Network('240e:1234:5678:10::/64')
        self.assertEqual(compose_ipv6_address(subnet, host_int=1), '240e:1234:5678:10::1/64')
        self.assertEqual(
            compose_ipv6_address(subnet, host_int=0x88),
            '240e:1234:5678:10::88/64',
        )
        # 52:54:00:12:34:56 -> flip U/L bit -> 50:54:00:ff:fe:12:34:56
        self.assertEqual(
            compose_ipv6_address(subnet, eui64_mac='52:54:00:12:34:56'),
            '240e:1234:5678:10:5054:ff:fe12:3456/64',
        )
        with self.assertRaises(ValueError):
            compose_ipv6_address(IPv6Network('240e:1234:5678:10::/62'), eui64_mac='52:54:00:12:34:56')

    def test_allocate_subnets_mixed_lengths_and_persistence(self):
        reqs = [
            AllocationRequest(consumer_id='iface:eth1:wan', pool_name='wan', subnet_id=0),
            AllocationRequest(consumer_id='iface:eth2:wan', pool_name='wan', prefix_length=62),
            AllocationRequest(consumer_id='iface:eth3:wan', pool_name='wan'),
        ]
        # eth2 wants a /62; slot 0 (::/62) overlaps eth1 (::/64), so it must land on ::4::/62 (slot 1).
        allocs, warnings, slots = allocate_subnets('240e:1234:5678:10::/60', reqs, {})
        self.assertEqual(warnings, [])
        self.assertEqual(str(allocs['iface:eth1:wan'][0]), '240e:1234:5678:10::/64')
        self.assertEqual(allocs['iface:eth1:wan'][1], 0)
        self.assertEqual(str(allocs['iface:eth2:wan'][0]), '240e:1234:5678:14::/62')
        self.assertEqual(allocs['iface:eth2:wan'][1], 1)
        # eth3 should take the lowest free /64 -> slot 1 (:11::/64)
        self.assertEqual(str(allocs['iface:eth3:wan'][0]), '240e:1234:5678:11::/64')
        self.assertEqual(allocs['iface:eth3:wan'][1], 1)

        # Re-running with persisted slots keeps assignments stable.
        allocs2, warnings2, _ = allocate_subnets('240e:1234:5678:10::/60', reqs, slots)
        self.assertEqual(warnings2, [])
        self.assertEqual(allocs2, allocs)

    def test_allocate_subnets_conflict_and_out_of_range(self):
        reqs = [
            AllocationRequest(consumer_id='a', pool_name='wan', subnet_id=2),
            AllocationRequest(consumer_id='b', pool_name='wan', subnet_id=2),
            AllocationRequest(consumer_id='c', pool_name='wan', subnet_id=99),
        ]
        allocs, warnings, _ = allocate_subnets('240e:1234:5678:10::/60', reqs, {})
        self.assertIn('a', allocs)
        self.assertNotIn('b', allocs)
        self.assertNotIn('c', allocs)
        self.assertEqual(len(warnings), 2)

    def test_uses_dhcpv6_pool(self):
        self.assertTrue(uses_dhcpv6_pool({'dhcpv6_options': {'pd': {'0': {'pool': 'wan-pd'}}}}))
        self.assertFalse(uses_dhcpv6_pool({'dhcpv6_options': {'pd': {'0': {'interface': {'eth1': {}}}}}}))
        self.assertFalse(uses_dhcpv6_pool({}))


class TestPoolStateMachine(unittest.TestCase):
    def test_full_pd_lifecycle_and_graceful_deprecation(self):
        sm = PoolStateMachine(
            specs={'wan-pd': PoolSpec(name='wan-pd', deprecate_old_prefix=1800, unreachable_route=True)},
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan-pd',
                    pool_name='wan-pd',
                    subnet_id=1,
                    address='::1/64',
                    interface='eth1',
                )
            ],
        )

        # Initial BOUND6
        changed = sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=1000.0,
        )
        self.assertTrue(changed)
        allocs, routes, warnings = sm.compute_allocations(now=1000.0)
        self.assertEqual(warnings, [])
        self.assertEqual(len(allocs), 1)
        self.assertEqual(allocs[0].address, '240e:100:200:11::1/64')
        self.assertFalse(allocs[0].deprecated)
        self.assertEqual(routes, [('240e:100:200:10::/60', None)])

        # RENEW6 with same prefix refreshes lifetimes
        changed = sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'RENEW6',
            [{'prefix': '240e:100:200:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=2000.0,
        )
        self.assertTrue(changed)
        allocs, _, _ = sm.compute_allocations(now=2500.0)
        self.assertEqual(len(allocs), 1)
        self.assertEqual(allocs[0].preferred_lifetime, 3100)
        self.assertEqual(allocs[0].valid_lifetime, 6700)

        # Renumbering: old prefix transitions to deprecated with preferred=0
        changed = sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:20::/60', 'pltime': 3600, 'vltime': 7200}],
            now=3000.0,
        )
        self.assertTrue(changed)
        allocs, routes, _ = sm.compute_allocations(now=3100.0)
        by_addr = {a.address: a for a in allocs}
        self.assertIn('240e:100:200:11::1/64', by_addr)
        self.assertIn('240e:100:200:21::1/64', by_addr)
        self.assertTrue(by_addr['240e:100:200:11::1/64'].deprecated)
        self.assertEqual(by_addr['240e:100:200:11::1/64'].preferred_lifetime, 0)
        self.assertEqual(by_addr['240e:100:200:11::1/64'].valid_lifetime, 1700)
        self.assertEqual(routes, [('240e:100:200:20::/60', None)])

        # After grace period expires, old prefix is garbage collected
        self.assertFalse(sm.gc_expired(now=4799.0))
        self.assertTrue(sm.gc_expired(now=4800.0))
        allocs, _, _ = sm.compute_allocations(now=4800.0)
        self.assertEqual([a.address for a in allocs], ['240e:100:200:21::1/64'])

        # EXPIRE6 deprecates the remaining active prefix
        self.assertTrue(sm.apply_pd_event('wan-pd', 'pppoe0:pd0', 'EXPIRE6', [], now=5000.0))
        allocs, routes, _ = sm.compute_allocations(now=5000.0)
        self.assertEqual(len(allocs), 1)
        self.assertTrue(allocs[0].deprecated)
        self.assertEqual(routes, [])

    def test_rebind6_vltime_zero_triggers_deprecation(self):
        # RFC 8415 / dhcpcd REBIND6 carries old prefix with vltime=0 alongside new prefix
        sm = PoolStateMachine(
            specs={'wan-pd': PoolSpec(name='wan-pd', deprecate_old_prefix=600)},
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan-pd',
                    pool_name='wan-pd',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                )
            ],
        )
        sm.apply_pd_event(
            'wan-pd',
            'eth0:pd0',
            'BOUND6',
            [{'prefix': '2001:db8:cafe:10::/60', 'pltime': 120, 'vltime': 300}],
            now=100.0,
        )
        sm.apply_pd_event(
            'wan-pd',
            'eth0:pd0',
            'REBIND6',
            [
                {'prefix': '2001:db8:cafe:20::/60', 'pltime': 120, 'vltime': 300},
                {'prefix': '2001:db8:cafe:10::/60', 'pltime': 0, 'vltime': 0},
            ],
            now=200.0,
        )
        allocs, _, _ = sm.compute_allocations(now=210.0)
        by_addr = {a.address: a for a in allocs}
        self.assertIn('2001:db8:cafe:20::1/64', by_addr)
        self.assertIn('2001:db8:cafe:10::1/64', by_addr)
        self.assertFalse(by_addr['2001:db8:cafe:20::1/64'].deprecated)
        self.assertTrue(by_addr['2001:db8:cafe:10::1/64'].deprecated)
        self.assertEqual(by_addr['2001:db8:cafe:10::1/64'].preferred_lifetime, 0)

    def test_static_ula_and_dynamic_pd_coexist(self):
        sm = PoolStateMachine(
            specs={
                'ula': PoolSpec(
                    name='ula',
                    static_prefixes=('fd12:3456:789a::/48',),
                    unreachable_route=False,
                ),
                'wan': PoolSpec(name='wan', unreachable_route=True),
            },
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:ula',
                    pool_name='ula',
                    subnet_id=10,
                    address='::1/64',
                    interface='eth1',
                ),
                AllocationRequest(
                    consumer_id='iface:eth1:wan',
                    pool_name='wan',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                ),
            ],
        )
        sm.apply_pd_event(
            'wan',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:aaa:bbb:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=100.0,
        )
        allocs, routes, warnings = sm.compute_allocations(now=100.0)
        self.assertEqual(warnings, [])
        addrs = sorted(a.address for a in allocs)
        self.assertEqual(addrs, ['240e:aaa:bbb:10::1/64', 'fd12:3456:789a:a::1/64'])
        self.assertEqual(routes, [('240e:aaa:bbb:10::/60', None)])
        # Static prefix has infinite lifetime
        ula_entry = [a for a in allocs if a.pool_name == 'ula'][0]
        self.assertEqual(ula_entry.valid_lifetime, INFINITY_LIFETIME)


class TestSystemApplierAndHookParser(unittest.TestCase):
    def test_system_applier_reconciles_only_managed_state(self):
        calls = []

        def fake_run(cmd):
            calls.append(cmd)
            return 0, ''

        applier = SystemApplier(
            cmd_runner=fake_run,
            iface_exists=lambda ifname: ifname in {'eth1', 'eth2'},
            managed_addrs={'eth1': {'240e:a::1/64'}},
            managed_routes={('240e:a::/60', None)},
        )

        sm = PoolStateMachine(
            specs={'wan': PoolSpec(name='wan', unreachable_route=True)},
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan',
                    pool_name='wan',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                )
            ],
        )
        sm.apply_pd_event(
            'wan',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:b::/60', 'pltime': 300, 'vltime': 900}],
            now=100.0,
        )
        allocs, routes, _ = sm.compute_allocations(now=100.0)
        errors = applier.reconcile(allocs, routes)
        self.assertEqual(errors, [])

        self.assertIn(['ip', '-6', 'addr', 'del', '240e:a::1/64', 'dev', 'eth1'], calls)
        self.assertIn(
            [
                'ip', '-6', 'addr', 'replace', '240e:b::1/64', 'dev', 'eth1',
                'valid_lft', '900', 'preferred_lft', '300',
            ],
            calls,
        )
        self.assertIn(
            ['ip', '-6', 'route', 'del', 'unreachable', '240e:a::/60', 'proto', 'static', 'metric', '256'],
            calls,
        )
        self.assertIn(
            ['ip', '-6', 'route', 'replace', 'unreachable', '240e:b::/60', 'proto', 'static', 'metric', '256'],
            calls,
        )
        self.assertEqual(applier.managed_addrs, {'eth1': {'240e:b::1/64'}})
        self.assertEqual(applier.managed_routes, {('240e:b::/60', None)})

    def test_parse_dhcpcd_pd_env(self):
        env = {
            'interface': 'pppoe0',
            'reason': 'BOUND6',
            'new_dhcp6_ia_pd0_prefix1': '240e:1234:5678:10::',
            'new_dhcp6_ia_pd0_prefix1_length': '60',
            'new_dhcp6_ia_pd0_prefix1_pltime': '3600',
            'new_dhcp6_ia_pd0_prefix1_vltime': '7200',
            'old_dhcp6_ia_pd0_prefix1': '240e:1234:5678:00::',
            'old_dhcp6_ia_pd0_prefix1_length': '60',
            'new_dhcp6_name_servers': '2400:3200::1 2400:3200:baba::1',
            'new_dhcp6_domain_search': 'home.arpa',
        }
        parsed = parse_dhcpcd_pd_env(env)
        self.assertEqual(parsed['interface'], 'pppoe0')
        self.assertEqual(parsed['reason'], 'BOUND6')
        self.assertEqual(
            parsed['pd_new']['0'],
            [{'prefix': '240e:1234:5678:10::/60', 'pltime': 3600, 'vltime': 7200}],
        )
        self.assertEqual(
            parsed['pd_old']['0'],
            [{'prefix': '240e:1234:5678:00::/60', 'pltime': INFINITY_LIFETIME, 'vltime': INFINITY_LIFETIME}],
        )
        self.assertEqual(parsed['dns_servers'], ['2400:3200::1', '2400:3200:baba::1'])
        self.assertEqual(parsed['domain_search'], ['home.arpa'])

    def test_parse_dhcpcd9_iaid_env_format(self):
        # Real dhcpcd-9.4.1 environment uses 1-based option index and hex _iaid
        env = {
            'interface': 'eth0',
            'reason': 'BOUND6',
            'new_dhcp6_ia_pd1_iaid': '00000000',
            'new_dhcp6_ia_pd1_prefix1': '2001:db8:cafe:10::',
            'new_dhcp6_ia_pd1_prefix1_length': '60',
            'new_dhcp6_ia_pd1_prefix1_pltime': '120',
            'new_dhcp6_ia_pd1_prefix1_vltime': '300',
        }
        parsed = parse_dhcpcd_pd_env(env)
        self.assertEqual(
            parsed['pd_new']['0'],
            [{'prefix': '2001:db8:cafe:10::/60', 'pltime': 120, 'vltime': 300}],
        )

    @unittest.skipIf(jinja2 is None, 'jinja2 is not installed')
    def test_dhcpcd_templates_render(self):
        tmpl_dir = os.path.join(
            os.path.dirname(__file__), '..', '..', 'data', 'templates', 'dhcp-client'
        )
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(tmpl_dir))
        env.tests['vyos_defined'] = lambda v: not isinstance(v, jinja2.Undefined) and v is not None

        conf_tmpl = env.get_template('dhcpcd-pd.conf.j2')
        rendered_conf = conf_tmpl.render(
            ifname='pppoe0',
            dhcpcd_pd_hook='/usr/libexec/vyos/system/on-dhcpcd-pd-event.py',
            dhcpv6_options={
                'no_release': {},
                'rapid_commit': {},
                'pd': {'0': {'length': '60', 'pool': 'wan-pd'}},
            },
        )
        self.assertIn('ipv6only', rendered_conf)
        self.assertIn('noipv6rs', rendered_conf)
        self.assertIn('persistent', rendered_conf)
        self.assertIn('option rapid_commit', rendered_conf)
        self.assertIn('ia_pd 0/::/60', rendered_conf)

        override_tmpl = env.get_template('dhcpcd-pd.override.conf.j2')
        rendered_override = override_tmpl.render(
            ifname='pppoe0',
            dhcpcd_pd_dir='/run/dhcpcd-pd',
            vrf='WAN',
        )
        self.assertIn('After=ppp@pppoe0.service', rendered_override)
        self.assertIn('ip vrf exec WAN /usr/sbin/dhcpcd -B -6 -f /run/dhcpcd-pd/dhcpcd-pd.pppoe0.conf pppoe0', rendered_override)


class TestRouterAdvertAndKeaExpansion(unittest.TestCase):
    def test_expand_router_advert_active_deprecated_and_static_ula(self):
        sm = PoolStateMachine(
            specs={'wan-pd': PoolSpec(name='wan-pd', deprecate_old_prefix=1800)},
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan-pd',
                    pool_name='wan-pd',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                )
            ],
        )
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=1000.0,
        )
        # Renumber to :20::/60 so :10::/60 enters RFC 9096 deprecation window.
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:20::/60', 'pltime': 600, 'vltime': 1200}],
            now=2000.0,
        )
        snap = sm.snapshot(now=2100.0)

        rtradv = {
            'interface': {
                'eth1': {
                    'prefix': {
                        'fd12:3456:789a:1::/64': {
                            'valid_lifetime': '86400',
                            'preferred_lifetime': '14400',
                        }
                    },
                    'from_pool': {
                        'wan-pd': {
                            'valid_lifetime': '900',
                            'preferred_lifetime': '300',
                            'decrement_lifetime': {},
                        }
                    },
                }
            }
        }
        self.assertTrue(has_router_advert_from_pool(rtradv))
        expanded = expand_router_advert_config(rtradv, snap)
        prefixes = expanded['interface']['eth1']['prefix']

        # Static ULA untouched.
        self.assertIn('fd12:3456:789a:1::/64', prefixes)
        # New active prefix uses configured lifetimes (300 < 500 rem, 900 < 1100 rem).
        self.assertEqual(prefixes['240e:100:200:20::/64']['preferred_lifetime'], '300')
        self.assertEqual(prefixes['240e:100:200:20::/64']['valid_lifetime'], '900')
        self.assertIn('decrement_lifetime', prefixes['240e:100:200:20::/64'])
        # Old prefix is deprecated with preferred_lifetime=0 and deprecate_prefix flag.
        self.assertEqual(prefixes['240e:100:200:10::/64']['preferred_lifetime'], '0')
        self.assertEqual(prefixes['240e:100:200:10::/64']['valid_lifetime'], '900')
        self.assertIn('deprecate_prefix', prefixes['240e:100:200:10::/64'])

    def test_expand_kea6_dynamic_subnet_ranges_static_and_pd(self):
        sm = PoolStateMachine(
            specs={'wan-pd': PoolSpec(name='wan-pd', deprecate_old_prefix=1800)},
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan-pd',
                    pool_name='wan-pd',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                    kind='interface',
                ),
                AllocationRequest(
                    consumer_id='kea-pd:LAN:wan-pd',
                    pool_name='wan-pd',
                    prefix_length=62,
                    interface='eth1',
                    kind='kea-pd',
                ),
            ],
        )
        dhcpv6 = {
            'shared_network_name': {
                'LAN': {
                    'from_pool': {
                        'wan-pd': {
                            'interface': 'eth1',
                            'subnet_id': '10',
                            'range': {
                                '0': {'start': '::1000', 'stop': '::2000'},
                            },
                            'static_mapping': {
                                'nas': {
                                    'duid': '00:01:02:03:04:05:06:07',
                                    'suffix': ['::88'],
                                }
                            },
                            'prefix_delegation': {
                                'prefix_length': '62',
                                'delegated_length': '64',
                            },
                        }
                    }
                }
            }
        }
        self.assertTrue(has_kea6_from_pool(dhcpv6))

        # Before WAN PD arrives, returns 0 cleanly and removes empty dynamic shared-network.
        empty_expanded, empty_count = expand_kea6_config(dhcpv6, sm.snapshot(now=100.0))
        self.assertEqual(empty_count, 0)
        self.assertNotIn('LAN', empty_expanded['shared_network_name'])

        # First /60 bound.
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=200.0,
        )
        expanded, count = expand_kea6_config(dhcpv6, sm.snapshot(now=200.0))
        self.assertEqual(count, 1)
        subnet_cfg = expanded['shared_network_name']['LAN']['subnet']['240e:100:200:10::/64']
        self.assertEqual(subnet_cfg['subnet_id'], '10')
        self.assertEqual(subnet_cfg['range']['0']['start'], '240e:100:200:10::1000')
        self.assertEqual(subnet_cfg['range']['0']['stop'], '240e:100:200:10::2000')
        self.assertEqual(
            subnet_cfg['static_mapping']['nas']['ipv6_address'],
            ['240e:100:200:10::88'],
        )
        # Downstream PD /62 must not overlap eth1 (:10::/64), so it lands on :14::/62.
        self.assertEqual(
            subnet_cfg['prefix_delegation'],
            {
                'prefix': {
                    '240e:100:200:14::': {
                        'prefix_length': '62',
                        'delegated_length': '64',
                    }
                }
            },
        )

        # Renumbering updates subnet, ranges, static mappings, and downstream PD prefix.
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:30::/60', 'pltime': 3600, 'vltime': 7200}],
            now=300.0,
        )
        expanded2, count2 = expand_kea6_config(dhcpv6, sm.snapshot(now=300.0))
        self.assertEqual(count2, 1)
        subnet_cfg2 = expanded2['shared_network_name']['LAN']['subnet']['240e:100:200:30::/64']
        self.assertEqual(
            subnet_cfg2['static_mapping']['nas']['ipv6_address'],
            ['240e:100:200:30::88'],
        )
        self.assertIn(
            '240e:100:200:34::',
            subnet_cfg2['prefix_delegation']['prefix'],
        )


class TestFirewallPoolGroups(unittest.TestCase):
    def _build_state(self):
        sm = PoolStateMachine(
            specs={
                'wan-pd': PoolSpec(name='wan-pd', deprecate_old_prefix=1800),
                'ula': PoolSpec(name='ula', static_prefixes=('fd12:3456:789a::/48',)),
            },
            requests=[
                AllocationRequest(
                    consumer_id='iface:eth1:wan-pd',
                    pool_name='wan-pd',
                    subnet_id=0,
                    address='::1/64',
                    interface='eth1',
                ),
                AllocationRequest(
                    consumer_id='iface:eth1:ula',
                    pool_name='ula',
                    subnet_id=1,
                    address='::1/64',
                    interface='eth1',
                ),
                AllocationRequest(
                    consumer_id='kea-pd:LAN:wan-pd',
                    pool_name='wan-pd',
                    prefix_length=62,
                    interface='eth1',
                    kind='kea-pd',
                ),
            ],
        )
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:10::/60', 'pltime': 3600, 'vltime': 7200}],
            now=100.0,
        )
        # Renumber so :10::/60 is deprecated and :20::/60 is active.
        sm.apply_pd_event(
            'wan-pd',
            'pppoe0:pd0',
            'BOUND6',
            [{'prefix': '240e:100:200:20::/60', 'pltime': 3600, 'vltime': 7200}],
            now=200.0,
        )
        return sm.snapshot(now=250.0)

    def test_resolve_whole_interface_slot_suffix_and_deprecated(self):
        snap = self._build_state()

        # Whole pool prefix (active only)
        self.assertEqual(
            resolve_firewall_pool_group_elements({'pool': {'wan-pd': {}}}, snap),
            ['240e:100:200:20::/60'],
        )
        # Whole pool prefix including deprecated
        self.assertEqual(
            resolve_firewall_pool_group_elements(
                {'include_deprecated': {}, 'pool': {'wan-pd': {}}}, snap
            ),
            ['240e:100:200:10::/60', '240e:100:200:20::/60'],
        )
        # Specific interface subnet
        self.assertEqual(
            resolve_firewall_pool_group_elements(
                {'pool': {'wan-pd': {'interface': 'eth1'}}}, snap
            ),
            ['240e:100:200:20::/64'],
        )
        # Unused slot derived directly from parent prefix
        self.assertEqual(
            resolve_firewall_pool_group_elements(
                {'pool': {'wan-pd': {'subnet_id': '5'}}}, snap
            ),
            ['240e:100:200:25::/64'],
        )
        # Multi-pool fixed host suffixes
        self.assertEqual(
            resolve_firewall_pool_group_elements(
                {
                    'pool': {
                        'wan-pd': {'interface': 'eth1', 'suffix': ['::88', '::99']},
                        'ula': {'interface': 'eth1', 'suffix': '::88'},
                    }
                },
                snap,
            ),
            ['240e:100:200:20::88', '240e:100:200:20::99', 'fd12:3456:789a:1::88'],
        )

    def test_populate_and_build_nft_commands(self):
        snap = self._build_state()
        fw_cfg = {
            'group': {
                'ipv6_pool_group': {
                    'NAS': {
                        'pool': {'wan-pd': {'interface': 'eth1', 'suffix': ['::88']}},
                    },
                    'EMPTY': {
                        'pool': {'missing-pool': {}},
                    },
                }
            }
        }
        populate_firewall_pool_groups(fw_cfg, snap)
        self.assertEqual(
            fw_cfg['group']['ipv6_pool_group']['NAS']['resolved_elements'],
            ['240e:100:200:20::88'],
        )
        self.assertEqual(
            fw_cfg['group']['ipv6_pool_group']['EMPTY']['resolved_elements'],
            [],
        )

        valid_sets = [
            ('ip6 vyos_filter', 'IP6P_NAS'),
            ('ip6 vyos_mangle', 'IP6P_NAS'),
            ('ip6 vyos_filter', 'IP6P_EMPTY'),
        ]
        script = build_nft_pool_group_commands(fw_cfg, snap, valid_sets)
        self.assertIn('flush set ip6 vyos_filter IP6P_NAS', script)
        self.assertIn('add element ip6 vyos_filter IP6P_NAS { 240e:100:200:20::88 }', script)
        self.assertIn('flush set ip6 vyos_mangle IP6P_NAS', script)
        self.assertIn('add element ip6 vyos_mangle IP6P_NAS { 240e:100:200:20::88 }', script)
        # Empty pool flushes cleanly without invalid empty add element
        self.assertIn('flush set ip6 vyos_filter IP6P_EMPTY', script)
        self.assertNotIn('add element ip6 vyos_filter IP6P_EMPTY', script)

    @unittest.skipIf(jinja2 is None, 'jinja2 is not installed')
    def test_kea_dhcp6_global_option_data_combinations(self):
        import json

        tmpl_dir = os.path.join(
            os.path.dirname(__file__), '..', '..', 'data', 'templates', 'dhcp-server'
        )
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(tmpl_dir))
        env.tests['vyos_defined'] = lambda v: not isinstance(v, jinja2.Undefined) and v is not None
        env.filters['kea6_shared_network_json'] = lambda v: '[]'
        tmpl = env.get_template('kea-dhcp6.conf.j2')

        for has_ns in (False, True):
            for has_ds in (False, True):
                for has_pref in (False, True):
                    gp = {}
                    if has_ns:
                        gp['name_server'] = ['2001:db8::53']
                    if has_ds:
                        gp['domain_search'] = ['a.example', 'b.example']
                    ctx = {
                        'lease_file': '/config/dhcp/dhcp6-leases.csv',
                        'machine': 'x86_64',
                        'log_level': 'info',
                        'global_parameters': gp,
                    }
                    if has_pref:
                        ctx['preference'] = '10'
                    rendered = tmpl.render(**ctx)
                    data = json.loads(rendered)
                    opts = data['Dhcp6']['option-data']
                    self.assertEqual(len(opts), int(has_ns) + int(has_ds) + int(has_pref))
                    if has_ds:
                        self.assertIn(
                            {
                                'name': 'domain-search',
                                'code': 24,
                                'space': 'dhcp6',
                                'csv-format': True,
                                'data': 'a.example, b.example',
                            },
                            opts,
                        )


if __name__ == '__main__':
    unittest.main()
