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
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import json
import os
import unittest

from vyos import ConfigError
from vyos.ipv6_pool import expand_kea6_config
from vyos.kea import kea6_parse_subnet
from vyos.kea import kea_merge_ddns_configs
from vyos.kea import kea_verify_ddns_config
from vyos.template import kea6_shared_network_json
from vyos.template import render_to_string


def _sample_ddns(
    domain='device.local.unsvc.net.',
    key_name='opnsense',
    secret='nC6PeMHNF6qjSfKm5XKchi7QdkoCBo0cWPZpTMncQ6k=',
    algo='sha256',
    dns_ip='10.10.0.2',
):
    return {
        'send_updates': 'enable',
        'override_client_update': 'enable',
        'override_no_update': 'enable',
        'update_on_renew': 'enable',
        'qualifying_suffix': domain,
        'tsig_key': {
            key_name: {
                'algorithm': algo,
                'secret': secret,
            }
        },
        'forward_domain': {
            domain: {
                'key_name': key_name,
                'dns_server': {
                    '1': {'address': dns_ip},
                },
            }
        },
    }


class TestKeaDdns(unittest.TestCase):
    def test_verify_valid_and_sibling_key(self):
        ddns = _sample_ddns()
        kea_verify_ddns_config(ddns)

        v6_using_v4_key = {
            'send_updates': 'enable',
            'forward_domain': {
                'v6.local.unsvc.net.': {
                    'key_name': 'opnsense',
                    'dns_server': {'1': {'address': '10.10.0.2'}},
                }
            },
        }
        with self.assertRaises(ConfigError):
            kea_verify_ddns_config(v6_using_v4_key)
        kea_verify_ddns_config(v6_using_v4_key, sibling_tsig_keys={'opnsense'})

    def test_verify_invalid_key_and_server(self):
        with self.assertRaises(ConfigError):
            kea_verify_ddns_config({'tsig_key': {'bad': {'algorithm': 'sha256'}}})
        with self.assertRaises(ConfigError):
            kea_verify_ddns_config({'tsig_key': {'bad': {'secret': 'AAAA'}}})
        with self.assertRaises(ConfigError):
            kea_verify_ddns_config({
                'forward_domain': {
                    'example.lan.': {'dns_server': {'1': {}}},
                }
            })

    def test_merge_ddns_configs(self):
        self.assertIsNone(kea_merge_ddns_configs(None, None))

        v4 = _sample_ddns()
        v6_same = _sample_ddns()
        merged_same = kea_merge_ddns_configs(v4, v6_same)
        self.assertEqual(list(merged_same['tsig_key'].keys()), ['opnsense'])
        self.assertEqual(
            list(merged_same['forward_domain'].keys()),
            ['device.local.unsvc.net.'],
        )

        v6_extra = {
            'reverse_domain': {
                '8.4.0.a.8.0.0.d.4.2.d.f.ip6.arpa.': {
                    'key_name': 'opnsense',
                    'dns_server': {'1': {'address': '10.10.0.2', 'port': '53'}},
                }
            }
        }
        merged_extra = kea_merge_ddns_configs(v4, v6_extra)
        self.assertIn('forward_domain', merged_extra)
        self.assertIn('reverse_domain', merged_extra)

        v6_conflict_key = _sample_ddns(secret='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
        with self.assertRaises(ConfigError):
            kea_merge_ddns_configs(v4, v6_conflict_key)

        v6_conflict_domain = _sample_ddns(dns_ip='10.10.0.3')
        with self.assertRaises(ConfigError):
            kea_merge_ddns_configs(v4, v6_conflict_domain)

    def test_kea6_parse_and_expand_ddns(self):
        subnet_cfg = {
            'subnet_id': '1',
            'dynamic_dns_update': {
                'send_updates': 'enable',
                'qualifying_suffix': 'sub.local.',
            },
        }
        parsed = kea6_parse_subnet('fd24:d008:a048::/48', subnet_cfg)
        self.assertTrue(parsed['ddns-send-updates'])
        self.assertEqual(parsed['ddns-qualifying-suffix'], 'sub.local.')

        shared = json.loads(
            kea6_shared_network_json({
                'lan6': {
                    'dynamic_dns_update': {
                        'send_updates': 'enable',
                        'ttl_percent': '75',
                    },
                    'subnet': {'fd24:d008:a048::/48': subnet_cfg},
                }
            })
        )
        self.assertTrue(shared[0]['ddns-send-updates'])
        self.assertEqual(shared[0]['ddns-ttl-percent'], 0.75)
        self.assertEqual(shared[0]['subnet6'][0]['ddns-qualifying-suffix'], 'sub.local.')

        dhcpv6 = {
            'shared_network_name': {
                'lan6': {
                    'from_pool': {
                        'wan-pd': {
                            'interface': 'eth1',
                            'subnet_id': '2',
                            'dynamic_dns_update': {
                                'send_updates': 'enable',
                                'qualifying_suffix': 'pd.local.',
                            },
                        }
                    }
                }
            }
        }
        pool_state = {
            'allocations': [
                {
                    'kind': 'interface',
                    'interface': 'eth1',
                    'pool_name': 'wan-pd',
                    'subnet': '2001:db8:1::/64',
                }
            ]
        }
        expanded, count = expand_kea6_config(dhcpv6, pool_state)
        self.assertEqual(count, 1)
        fp_sub = expanded['shared_network_name']['lan6']['subnet']['2001:db8:1::/64']
        self.assertEqual(fp_sub['dynamic_dns_update']['qualifying_suffix'], 'pd.local.')

    def test_render_kea6_and_d2_templates(self):
        ddns = _sample_ddns()
        dhcpv6 = {
            'listen_interface': ['eth1'],
            'lease_file': '/config/dhcp/dhcp6-leases.csv',
            'machine': 'x86_64',
            'log_level': 'info',
            'global_parameters': {'name_server': ['fd24:d008:a048::2']},
            'dynamic_dns_update': ddns,
            'shared_network_name': {
                'lan6': {
                    'dynamic_dns_update': {'conflict_resolution': 'enable'},
                    'subnet': {
                        'fd24:d008:a048::/48': {
                            'subnet_id': '1',
                            'interface': 'eth1',
                            'lease_time': {'default': '7200'},
                            'option': {
                                'name_server': ['fd24:d008:a048::2'],
                                'domain_search': ['device.local.unsvc.net'],
                            },
                            'range': {
                                'lan6': {
                                    'start': 'fd24:d008:a048::1:0',
                                    'stop': 'fd24:d008:a048::ffff:ffff:fffe:ffff',
                                }
                            },
                            'dynamic_dns_update': {'generated_prefix': 'host6'},
                        }
                    },
                }
            },
        }
        templates_dir = os.path.abspath(
            os.path.join(os.path.dirname(__file__), '..', '..', 'data', 'templates')
        )
        rendered6 = render_to_string(
            'dhcp-server/kea-dhcp6.conf.j2', dhcpv6, location=templates_dir
        )
        obj6 = json.loads(rendered6)
        self.assertTrue(obj6['Dhcp6']['dhcp-ddns']['enable-updates'])
        self.assertTrue(obj6['Dhcp6']['ddns-send-updates'])
        self.assertEqual(obj6['Dhcp6']['ddns-qualifying-suffix'], 'device.local.unsvc.net.')
        self.assertTrue(obj6['Dhcp6']['shared-networks'][0]['ddns-use-conflict-resolution'])
        self.assertEqual(
            obj6['Dhcp6']['shared-networks'][0]['subnet6'][0]['ddns-generated-prefix'],
            'host6',
        )

        merged_d2 = kea_merge_ddns_configs(ddns, _sample_ddns())
        rendered_d2 = render_to_string(
            'dhcp-server/kea-dhcp-ddns.conf.j2',
            {'dynamic_dns_update': merged_d2, 'log_level': 'info'},
            location=templates_dir,
        )
        obj_d2 = json.loads(rendered_d2)
        self.assertEqual(len(obj_d2['DhcpDdns']['tsig-keys']), 1)
        self.assertEqual(obj_d2['DhcpDdns']['tsig-keys'][0]['algorithm'], 'HMAC-SHA256')
        self.assertEqual(len(obj_d2['DhcpDdns']['forward-ddns']['ddns-domains']), 1)


if __name__ == '__main__':
    unittest.main()
