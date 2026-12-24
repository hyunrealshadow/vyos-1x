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

"""Core IPv6 prefix pool engine (RouterOS-style ipv6-pool / from-pool)."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict
from dataclasses import dataclass
from ipaddress import IPv6Address
from ipaddress import IPv6Network
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from typing import Callable
from typing import Optional

STATE_DIR = '/run/vyos-ipv6-pool'
STATE_FILE = '/run/vyos-ipv6-pool/state.json'
PERSIST_SLOTS_FILE = '/config/ipv6-pool-slots.json'
CONTROL_SOCKET = '/run/vyos-ipv6-pool/poold.sock'
DHCPCD_PD_DIR = '/run/dhcpcd-pd'
DHCPCD_PD_HOOK = '/usr/libexec/vyos/system/on-dhcpcd-pd-event.py'

INFINITY_LIFETIME = 0xFFFFFFFF
DEFAULT_DEPRECATE_SECONDS = 1800
DEFAULT_PREFIX_LENGTH = 64
UNREACHABLE_ROUTE_METRIC = 256

_BOUND_REASONS = frozenset({'BOUND6', 'RENEW6', 'REBIND6', 'REBOOT6', 'INFORM6'})
_RELEASE_REASONS = frozenset({'EXPIRE6', 'RELEASE6', 'STOP6', 'NOCARRIER', 'DEPARTED'})

_PD_PREFIX_RE = re.compile(r'^(new|old)_dhcp6_ia_pd(\d+)_prefix(\d+)$')
_MAC_RE = re.compile(r'^([0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}$')


@dataclass
class PoolSpec:
    """Configuration definition of a named IPv6 prefix pool."""

    name: str
    default_prefix_length: int = DEFAULT_PREFIX_LENGTH
    static_prefixes: tuple[str, ...] = ()
    deprecate_old_prefix: int = DEFAULT_DEPRECATE_SECONDS
    unreachable_route: bool = True
    description: str = ''

    def to_dict(self) -> dict:
        data = asdict(self)
        data['static_prefixes'] = list(self.static_prefixes)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> 'PoolSpec':
        return cls(
            name=str(data['name']),
            default_prefix_length=int(data.get('default_prefix_length', DEFAULT_PREFIX_LENGTH)),
            static_prefixes=tuple(data.get('static_prefixes', ())),
            deprecate_old_prefix=int(data.get('deprecate_old_prefix', DEFAULT_DEPRECATE_SECONDS)),
            unreachable_route=bool(data.get('unreachable_route', True)),
            description=str(data.get('description', '')),
        )


@dataclass
class PoolPrefix:
    """A single active or deprecated parent prefix inside a pool."""

    prefix: str
    source: str
    obtained_at: float
    valid_lifetime: int
    preferred_lifetime: int
    expires_at: Optional[float] = None
    deprecated: bool = False
    deprecate_until: Optional[float] = None
    vrf: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'PoolPrefix':
        return cls(
            prefix=str(data['prefix']),
            source=str(data['source']),
            obtained_at=float(data['obtained_at']),
            valid_lifetime=int(data['valid_lifetime']),
            preferred_lifetime=int(data['preferred_lifetime']),
            expires_at=float(data['expires_at']) if data.get('expires_at') is not None else None,
            deprecated=bool(data.get('deprecated', False)),
            deprecate_until=(
                float(data['deprecate_until']) if data.get('deprecate_until') is not None else None
            ),
            vrf=data.get('vrf'),
        )


@dataclass
class AllocationRequest:
    """A consumer request for a sub-prefix (and optional address) from a pool."""

    consumer_id: str
    pool_name: str
    prefix_length: Optional[int] = None
    subnet_id: Optional[int] = None
    address: Optional[str] = None
    eui64: bool = False
    interface: Optional[str] = None
    vrf: Optional[str] = None
    kind: str = 'interface'

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'AllocationRequest':
        return cls(
            consumer_id=str(data['consumer_id']),
            pool_name=str(data['pool_name']),
            prefix_length=(
                int(data['prefix_length']) if data.get('prefix_length') is not None else None
            ),
            subnet_id=int(data['subnet_id']) if data.get('subnet_id') is not None else None,
            address=data.get('address'),
            eui64=bool(data.get('eui64', False)),
            interface=data.get('interface'),
            vrf=data.get('vrf'),
            kind=str(data.get('kind', 'interface')),
        )


@dataclass
class AllocatedEntry:
    """A concrete subnet and optional IPv6 address derived from a pool prefix."""

    consumer_id: str
    pool_name: str
    parent_prefix: str
    subnet: str
    address: Optional[str]
    interface: Optional[str]
    deprecated: bool
    valid_lifetime: int
    preferred_lifetime: int
    subnet_id: int
    vrf: Optional[str] = None
    kind: str = 'interface'

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'AllocatedEntry':
        return cls(
            consumer_id=str(data['consumer_id']),
            pool_name=str(data['pool_name']),
            parent_prefix=str(data['parent_prefix']),
            subnet=str(data['subnet']),
            address=data.get('address'),
            interface=data.get('interface'),
            deprecated=bool(data.get('deprecated', False)),
            valid_lifetime=int(data['valid_lifetime']),
            preferred_lifetime=int(data['preferred_lifetime']),
            subnet_id=int(data['subnet_id']),
            vrf=data.get('vrf'),
            kind=str(data.get('kind', 'interface')),
        )


def _mac_to_eui64_int(mac: str) -> int:
    """Convert a standard 48-bit MAC address to a 64-bit EUI-64 interface ID."""
    if not _MAC_RE.match(mac):
        raise ValueError(f'Invalid MAC address: {mac!r}')
    octets = [int(part, 16) for part in re.split(r'[:\-]', mac)]
    # Flip the universal/local bit (bit 1 of the first octet).
    octets[0] ^= 0x02
    eui_bytes = bytes([
        octets[0],
        octets[1],
        octets[2],
        0xFF,
        0xFE,
        octets[3],
        octets[4],
        octets[5],
    ])
    return int.from_bytes(eui_bytes, byteorder='big')


def parse_suffix_and_prefixlen(
    address_str: str,
    default_prefix_len: int = DEFAULT_PREFIX_LENGTH,
) -> tuple[int, int]:
    """Parse an IPv6 host suffix like '::1/64' or '::cafe:1' into (host_int, prefix_len).

    Validates that 32 <= prefix_len <= 128 and that the upper prefix_len bits are zero.
    """
    raw = address_str.strip()
    if '/' in raw:
        addr_part, plen_part = raw.split('/', 1)
        if not plen_part.isdigit():
            raise ValueError(f'Invalid prefix length in "{address_str}"')
        prefix_len = int(plen_part)
    else:
        addr_part = raw
        prefix_len = int(default_prefix_len)

    if prefix_len < 32 or prefix_len > 128:
        raise ValueError(f'Prefix length {prefix_len} out of supported range 32-128')

    addr_int = int(IPv6Address(addr_part))
    prefix_mask = ((1 << prefix_len) - 1) << (128 - prefix_len)
    if addr_int & prefix_mask:
        raise ValueError(
            f'Suffix address "{addr_part}" has non-zero bits within prefix length /{prefix_len}'
        )

    return addr_int, prefix_len


def compose_ipv6_address(
    subnet: IPv6Network,
    host_int: Optional[int] = None,
    eui64_mac: Optional[str] = None,
) -> str:
    """Combine a concrete subnet with a host suffix or MAC-based EUI-64 identifier."""
    if eui64_mac is not None:
        if subnet.prefixlen != 64:
            raise ValueError(
                f'EUI-64 requires a /64 subnet, got /{subnet.prefixlen} ({subnet})'
            )
        iid = _mac_to_eui64_int(eui64_mac)
    else:
        iid = 1 if host_int is None else int(host_int)

    host_bits = 128 - subnet.prefixlen
    if iid < 0 or iid >= (1 << host_bits):
        raise ValueError(
            f'Host identifier {iid} does not fit inside /{subnet.prefixlen} ({subnet})'
        )

    addr = IPv6Address(int(subnet.network_address) | iid)
    return f'{addr}/{subnet.prefixlen}'


def _parse_lifetime(raw: Optional[str | int], default: int = INFINITY_LIFETIME) -> int:
    if raw is None or raw == '':
        return default
    if isinstance(raw, int):
        return max(0, min(raw, INFINITY_LIFETIME))
    text = str(raw).strip().lower()
    if text in ('infinity', 'infinite'):
        return INFINITY_LIFETIME
    try:
        val = int(text)
    except ValueError:
        return default
    return max(0, min(val, INFINITY_LIFETIME))


def _effective_prefix_length(req: AllocationRequest, default_prefix_len: int) -> int:
    if req.prefix_length is not None:
        return int(req.prefix_length)
    if req.address:
        _, plen = parse_suffix_and_prefixlen(req.address, default_prefix_len)
        return plen
    return int(default_prefix_len)


def allocate_subnets(
    parent_prefix: str,
    requests: list[AllocationRequest],
    persisted_slots: dict[str, int],
    default_prefix_len: int = DEFAULT_PREFIX_LENGTH,
) -> tuple[dict[str, tuple[IPv6Network, int]], list[str], dict[str, int]]:
    """Allocate non-overlapping subnets of potentially mixed lengths from parent_prefix.

    Returns (allocations, warnings, updated_persisted_slots) where:
      - allocations maps consumer_id -> (IPv6Network, subnet_id)
      - warnings is a list of human-readable issues (conflicts, out of space, etc.)
      - updated_persisted_slots is a copy of persisted_slots with newly assigned slots
    """
    parent = IPv6Network(parent_prefix, strict=False)
    parent_start = int(parent.network_address)
    allocations: dict[str, tuple[IPv6Network, int]] = {}
    warnings: list[str] = []
    updated_slots = dict(persisted_slots)
    placed: list[tuple[str, IPv6Network]] = []

    def _slot_to_network(slot: int, target_len: int) -> Optional[IPv6Network]:
        if target_len < parent.prefixlen or target_len > 128:
            return None
        diff = target_len - parent.prefixlen
        max_slots = 1 << diff
        if slot < 0 or slot >= max_slots:
            return None
        block_size = 1 << (128 - target_len)
        return IPv6Network((parent_start + slot * block_size, target_len))

    def _overlaps(candidate: IPv6Network) -> Optional[str]:
        for owner, existing in placed:
            if candidate.overlaps(existing):
                return owner
        return None

    # Sort deterministically for reproducible allocation across restarts.
    explicit_reqs = sorted(
        (r for r in requests if r.subnet_id is not None),
        key=lambda r: (r.consumer_id,),
    )
    auto_reqs = sorted(
        (r for r in requests if r.subnet_id is None),
        key=lambda r: (r.consumer_id,),
    )

    # 1. Place explicit subnet-id requests first.
    for req in explicit_reqs:
        try:
            target_len = _effective_prefix_length(req, default_prefix_len)
        except ValueError as err:
            warnings.append(f'{req.consumer_id}: {err}')
            continue

        if target_len < parent.prefixlen:
            warnings.append(
                f'{req.consumer_id}: requested /{target_len} is larger than parent {parent}'
            )
            continue

        slot = int(req.subnet_id)  # type: ignore[arg-type]
        candidate = _slot_to_network(slot, target_len)
        if candidate is None:
            max_id = (1 << (target_len - parent.prefixlen)) - 1
            warnings.append(
                f'{req.consumer_id}: subnet-id {slot} out of range 0..{max_id} for '
                f'{parent} -> /{target_len}'
            )
            continue

        conflict = _overlaps(candidate)
        if conflict is not None:
            warnings.append(
                f'{req.consumer_id}: subnet-id {slot} ({candidate}) overlaps {conflict}'
            )
            continue

        allocations[req.consumer_id] = (candidate, slot)
        placed.append((req.consumer_id, candidate))
        updated_slots[req.consumer_id] = slot

    # 2. Place automatic requests, honoring persisted slots when still free.
    for req in auto_reqs:
        try:
            target_len = _effective_prefix_length(req, default_prefix_len)
        except ValueError as err:
            warnings.append(f'{req.consumer_id}: {err}')
            continue

        if target_len < parent.prefixlen:
            warnings.append(
                f'{req.consumer_id}: requested /{target_len} is larger than parent {parent}'
            )
            continue

        chosen: Optional[tuple[IPv6Network, int]] = None
        if req.consumer_id in updated_slots:
            prev_slot = int(updated_slots[req.consumer_id])
            candidate = _slot_to_network(prev_slot, target_len)
            if candidate is not None and _overlaps(candidate) is None:
                chosen = (candidate, prev_slot)

        if chosen is None:
            max_slots = 1 << (target_len - parent.prefixlen)
            for slot in range(max_slots):
                candidate = _slot_to_network(slot, target_len)
                if candidate is not None and _overlaps(candidate) is None:
                    chosen = (candidate, slot)
                    break

        if chosen is None:
            warnings.append(
                f'{req.consumer_id}: no free /{target_len} subnet available in {parent}'
            )
            continue

        candidate, slot = chosen
        allocations[req.consumer_id] = (candidate, slot)
        placed.append((req.consumer_id, candidate))
        updated_slots[req.consumer_id] = slot

    return allocations, warnings, updated_slots


class PoolStateMachine:
    """In-memory state machine managing named IPv6 prefix pools and allocations."""

    def __init__(
        self,
        specs: Optional[dict[str, PoolSpec]] = None,
        dynamic_prefixes: Optional[dict[str, list[PoolPrefix]]] = None,
        persisted_slots: Optional[dict[str, int]] = None,
        requests: Optional[list[AllocationRequest]] = None,
    ) -> None:
        self.specs: dict[str, PoolSpec] = dict(specs or {})
        self.dynamic_prefixes: dict[str, list[PoolPrefix]] = {
            k: list(v) for k, v in (dynamic_prefixes or {}).items()
        }
        self.persisted_slots: dict[str, int] = dict(persisted_slots or {})
        self.requests: list[AllocationRequest] = list(requests or [])
        self._explicit_spec_names: set[str] = set(self.specs.keys())

    def set_specs(self, specs: dict[str, PoolSpec]) -> None:
        """Replace configured pool specs while keeping implicit dynamic pool specs."""
        new_specs = dict(specs)
        self._explicit_spec_names = set(specs.keys())
        for pool_name, prefixes in self.dynamic_prefixes.items():
            if pool_name not in new_specs and prefixes:
                new_specs[pool_name] = PoolSpec(name=pool_name)
        self.specs = new_specs

    def set_requests(self, requests: list[AllocationRequest]) -> None:
        self.requests = list(requests)

    def _ensure_spec(self, pool_name: str, default_prefix_len: int = DEFAULT_PREFIX_LENGTH) -> PoolSpec:
        if pool_name not in self.specs:
            self.specs[pool_name] = PoolSpec(
                name=pool_name,
                default_prefix_length=default_prefix_len,
            )
        return self.specs[pool_name]

    def _deprecate_prefix(self, entry: PoolPrefix, grace: int, now: float) -> Optional[PoolPrefix]:
        if grace <= 0:
            return None
        if entry.deprecated:
            # Keep existing deprecation window if already draining.
            return entry
        entry.deprecated = True
        entry.preferred_lifetime = 0
        entry.deprecate_until = now + grace
        return entry

    def apply_pd_event(
        self,
        pool_name: str,
        source: str,
        reason: str,
        prefixes: list[dict],
        now: Optional[float] = None,
        vrf: Optional[str] = None,
        default_prefix_len: int = DEFAULT_PREFIX_LENGTH,
    ) -> bool:
        """Apply a DHCPv6-PD hook event for a given (pool_name, source).

        Returns True if the pool state changed.
        """
        ts = time.time() if now is None else float(now)
        spec = self._ensure_spec(pool_name, default_prefix_len=default_prefix_len)
        grace = max(0, int(spec.deprecate_old_prefix))
        current = list(self.dynamic_prefixes.get(pool_name, []))
        changed = False

        reason_upper = str(reason or '').upper()
        if reason_upper in _BOUND_REASONS:
            incoming_by_norm: dict[str, tuple[int, int]] = {}
            for item in prefixes:
                raw_pfx = item.get('prefix')
                if not raw_pfx:
                    continue
                norm = str(IPv6Network(raw_pfx, strict=False))
                pltime = _parse_lifetime(item.get('pltime'), INFINITY_LIFETIME)
                vltime = _parse_lifetime(item.get('vltime'), INFINITY_LIFETIME)
                # RFC 8415 / dhcpcd REBIND6 may include old prefixes with valid-lifetime 0
                # to signal revocation; treat them as absent so they enter RFC 9096 grace.
                if vltime == 0:
                    continue
                if vltime < pltime:
                    pltime = vltime
                incoming_by_norm[norm] = (pltime, vltime)

            updated: list[PoolPrefix] = []
            seen_active: set[str] = set()

            for entry in current:
                if entry.source != source:
                    updated.append(entry)
                    continue

                if entry.prefix in incoming_by_norm:
                    pltime, vltime = incoming_by_norm[entry.prefix]
                    expires_at = None if vltime == INFINITY_LIFETIME else ts + vltime
                    if (
                        entry.deprecated
                        or entry.valid_lifetime != vltime
                        or entry.preferred_lifetime != pltime
                        or entry.vrf != vrf
                        or entry.obtained_at != ts
                    ):
                        changed = True
                    entry.obtained_at = ts
                    entry.valid_lifetime = vltime
                    entry.preferred_lifetime = pltime
                    entry.expires_at = expires_at
                    entry.deprecated = False
                    entry.deprecate_until = None
                    entry.vrf = vrf
                    updated.append(entry)
                    seen_active.add(entry.prefix)
                else:
                    if not entry.deprecated:
                        changed = True
                    kept = self._deprecate_prefix(entry, grace, ts)
                    if kept is not None:
                        updated.append(kept)
                    else:
                        changed = True

            for norm, (pltime, vltime) in incoming_by_norm.items():
                if norm in seen_active:
                    continue
                expires_at = None if vltime == INFINITY_LIFETIME else ts + vltime
                updated.append(
                    PoolPrefix(
                        prefix=norm,
                        source=source,
                        obtained_at=ts,
                        valid_lifetime=vltime,
                        preferred_lifetime=pltime,
                        expires_at=expires_at,
                        deprecated=False,
                        deprecate_until=None,
                        vrf=vrf,
                    )
                )
                changed = True

            self.dynamic_prefixes[pool_name] = updated
            return changed

        if reason_upper in _RELEASE_REASONS:
            updated = []
            for entry in current:
                if entry.source != source:
                    updated.append(entry)
                    continue
                if not entry.deprecated:
                    changed = True
                kept = self._deprecate_prefix(entry, grace, ts)
                if kept is not None:
                    updated.append(kept)
                else:
                    changed = True
            self.dynamic_prefixes[pool_name] = updated
            return changed

        return False

    def gc_expired(self, now: Optional[float] = None) -> bool:
        """Drop deprecated prefixes past deprecate_until and active prefixes past expires_at."""
        ts = time.time() if now is None else float(now)
        changed = False
        for pool_name in list(self.dynamic_prefixes.keys()):
            kept: list[PoolPrefix] = []
            for entry in self.dynamic_prefixes[pool_name]:
                if entry.deprecated:
                    if entry.deprecate_until is not None and ts >= entry.deprecate_until:
                        changed = True
                        continue
                else:
                    if entry.expires_at is not None and ts >= entry.expires_at:
                        changed = True
                        continue
                kept.append(entry)
            if kept:
                self.dynamic_prefixes[pool_name] = kept
            else:
                self.dynamic_prefixes.pop(pool_name, None)
                if pool_name not in self._explicit_spec_names:
                    self.specs.pop(pool_name, None)
        return changed

    def _remaining_lifetimes(self, entry: PoolPrefix, now: float) -> tuple[int, int]:
        if entry.deprecated:
            if entry.deprecate_until is None:
                return 0, 0
            rem = max(1, int(entry.deprecate_until - now))
            return rem, 0

        if entry.valid_lifetime == INFINITY_LIFETIME:
            vlft = INFINITY_LIFETIME
        else:
            elapsed = max(0.0, now - entry.obtained_at)
            vlft = max(0, int(entry.valid_lifetime - elapsed))

        if entry.preferred_lifetime == INFINITY_LIFETIME:
            plft = INFINITY_LIFETIME
        else:
            elapsed = max(0.0, now - entry.obtained_at)
            plft = max(0, int(entry.preferred_lifetime - elapsed))

        if vlft < plft:
            plft = vlft
        return vlft, plft

    def _all_pool_prefixes(self, pool_name: str, now: float) -> list[PoolPrefix]:
        spec = self.specs.get(pool_name)
        entries: list[PoolPrefix] = []
        if spec:
            for raw_pfx in spec.static_prefixes:
                norm = str(IPv6Network(raw_pfx, strict=False))
                entries.append(
                    PoolPrefix(
                        prefix=norm,
                        source='static',
                        obtained_at=now,
                        valid_lifetime=INFINITY_LIFETIME,
                        preferred_lifetime=INFINITY_LIFETIME,
                        expires_at=None,
                        deprecated=False,
                        deprecate_until=None,
                        vrf=None,
                    )
                )
        entries.extend(self.dynamic_prefixes.get(pool_name, []))
        return entries

    def compute_allocations(
        self,
        now: Optional[float] = None,
        mac_lookup: Optional[Callable[[str], Optional[str]]] = None,
    ) -> tuple[list[AllocatedEntry], list[tuple[str, Optional[str]]], list[str]]:
        """Compute all concrete allocations and unreachable routes across every pool."""
        ts = time.time() if now is None else float(now)
        all_entries: list[AllocatedEntry] = []
        unreachable_routes: list[tuple[str, Optional[str]]] = []
        warnings: list[str] = []

        # Group requests by pool name.
        reqs_by_pool: dict[str, list[AllocationRequest]] = {}
        for req in self.requests:
            reqs_by_pool.setdefault(req.pool_name, []).append(req)

        pool_names = sorted(
            set(self.specs.keys())
            | set(self.dynamic_prefixes.keys())
            | set(reqs_by_pool.keys())
        )

        for pool_name in pool_names:
            spec = self.specs.get(pool_name) or PoolSpec(name=pool_name)
            pool_reqs = reqs_by_pool.get(pool_name, [])
            prefixes = self._all_pool_prefixes(pool_name, ts)

            for pfx_entry in prefixes:
                if not pfx_entry.deprecated and spec.unreachable_route:
                    route_key = (pfx_entry.prefix, pfx_entry.vrf)
                    if route_key not in unreachable_routes:
                        unreachable_routes.append(route_key)

                if not pool_reqs:
                    continue

                vlft, plft = self._remaining_lifetimes(pfx_entry, ts)
                if vlft <= 0:
                    continue

                subnet_map, pfx_warnings, updated_slots = allocate_subnets(
                    pfx_entry.prefix,
                    pool_reqs,
                    self.persisted_slots,
                    default_prefix_len=spec.default_prefix_length,
                )
                warnings.extend(pfx_warnings)
                # Persist slot assignments from active prefixes so renumbering keeps stable IDs.
                if not pfx_entry.deprecated:
                    self.persisted_slots.update(updated_slots)

                for req in pool_reqs:
                    if req.consumer_id not in subnet_map:
                        continue
                    subnet, slot = subnet_map[req.consumer_id]
                    addr_str: Optional[str] = None

                    if req.kind == 'interface':
                        try:
                            if req.eui64:
                                mac = mac_lookup(req.interface) if (mac_lookup and req.interface) else None
                                if mac:
                                    addr_str = compose_ipv6_address(subnet, eui64_mac=mac)
                                else:
                                    warnings.append(
                                        f'{req.consumer_id}: could not determine MAC for {req.interface}'
                                    )
                            elif req.address:
                                host_int, _ = parse_suffix_and_prefixlen(
                                    req.address, spec.default_prefix_length
                                )
                                addr_str = compose_ipv6_address(subnet, host_int=host_int)
                            else:
                                addr_str = compose_ipv6_address(subnet, host_int=1)
                        except ValueError as err:
                            warnings.append(f'{req.consumer_id}: {err}')
                            continue

                    all_entries.append(
                        AllocatedEntry(
                            consumer_id=req.consumer_id,
                            pool_name=pool_name,
                            parent_prefix=pfx_entry.prefix,
                            subnet=str(subnet),
                            address=addr_str,
                            interface=req.interface,
                            deprecated=pfx_entry.deprecated,
                            valid_lifetime=vlft,
                            preferred_lifetime=plft,
                            subnet_id=slot,
                            vrf=req.vrf if req.vrf is not None else pfx_entry.vrf,
                            kind=req.kind,
                        )
                    )

        return all_entries, unreachable_routes, warnings

    def snapshot(
        self,
        now: Optional[float] = None,
        mac_lookup: Optional[Callable[[str], Optional[str]]] = None,
        managed_addrs: Optional[dict[str, set[str]]] = None,
        managed_routes: Optional[set[tuple[str, Optional[str]]]] = None,
    ) -> dict:
        """Build a JSON-serializable state snapshot for state.json and op-mode queries."""
        ts = time.time() if now is None else float(now)
        allocations, unreachable_routes, warnings = self.compute_allocations(
            now=ts, mac_lookup=mac_lookup
        )

        pools_out: dict[str, dict] = {}
        all_pool_names = sorted(set(self.specs.keys()) | set(self.dynamic_prefixes.keys()))
        for name in all_pool_names:
            spec = self.specs.get(name) or PoolSpec(name=name)
            prefixes_out = []
            for pfx in self._all_pool_prefixes(name, ts):
                vlft, plft = self._remaining_lifetimes(pfx, ts)
                d = pfx.to_dict()
                d['remaining_valid'] = vlft
                d['remaining_preferred'] = plft
                if pfx.deprecated and pfx.deprecate_until is not None:
                    d['deprecate_remaining'] = max(0, int(pfx.deprecate_until - ts))
                else:
                    d['deprecate_remaining'] = 0
                prefixes_out.append(d)

            used = [a.to_dict() for a in allocations if a.pool_name == name]
            active_used_count = sum(1 for a in allocations if a.pool_name == name and not a.deprecated)
            pools_out[name] = {
                'spec': spec.to_dict(),
                'prefixes': prefixes_out,
                'used': used,
                'active_used_count': active_used_count,
            }

        return {
            'timestamp': ts,
            'pools': pools_out,
            'allocations': [a.to_dict() for a in allocations],
            'unreachable_routes': [
                {'prefix': p, 'vrf': v} for p, v in unreachable_routes
            ],
            'persisted_slots': dict(self.persisted_slots),
            'warnings': warnings,
            'managed_addrs': {
                iface: sorted(addrs) for iface, addrs in (managed_addrs or {}).items() if addrs
            },
            'managed_routes': [
                {'prefix': p, 'vrf': v} for p, v in sorted(managed_routes or set(), key=lambda x: (x[0], x[1] or ''))
            ],
        }


def _normalize_iaid(raw_iaid: str) -> str:
    cleaned = raw_iaid.strip().replace(':', '').replace('-', '')
    if cleaned.lower().startswith('0x'):
        cleaned = cleaned[2:]
    if not cleaned:
        return raw_iaid.strip()
    try:
        return str(int(cleaned, 16))
    except ValueError:
        return raw_iaid.strip()


def parse_dhcpcd_pd_env(env: dict[str, str]) -> dict:
    """Parse dhcpcd hook environment variables for DHCPv6-PD prefixes and DNS options.

    Note: dhcpcd 9.x names PD options by 1-based option index (new_dhcp6_ia_pd1_*)
    and exposes the configured IAID separately in new_dhcp6_ia_pd1_iaid (hex).
    We key returned pd_new / pd_old dicts by the normalized IAID (e.g. '0', '1')
    when available, falling back to the option index otherwise.
    """
    interface = env.get('interface', '')
    reason = env.get('reason', '')

    pd_new: dict[str, list[dict]] = {}
    pd_old: dict[str, list[dict]] = {}

    for key, value in env.items():
        match = _PD_PREFIX_RE.match(key)
        if not match or not value:
            continue
        bucket_name, opt_idx, idx = match.groups()
        prefix_addr = value.strip()
        prefix_len = env.get(f'{bucket_name}_dhcp6_ia_pd{opt_idx}_prefix{idx}_length', '').strip()
        if prefix_len:
            prefix_str = f'{prefix_addr}/{prefix_len}' if '/' not in prefix_addr else prefix_addr
        else:
            prefix_str = prefix_addr
        pltime = _parse_lifetime(
            env.get(f'{bucket_name}_dhcp6_ia_pd{opt_idx}_prefix{idx}_pltime'),
            INFINITY_LIFETIME,
        )
        vltime = _parse_lifetime(
            env.get(f'{bucket_name}_dhcp6_ia_pd{opt_idx}_prefix{idx}_vltime'),
            INFINITY_LIFETIME,
        )
        raw_iaid = env.get(f'{bucket_name}_dhcp6_ia_pd{opt_idx}_iaid', '')
        ia_key = _normalize_iaid(raw_iaid) if raw_iaid else opt_idx
        target = pd_new if bucket_name == 'new' else pd_old
        target.setdefault(ia_key, []).append(
            {
                'prefix': prefix_str,
                'pltime': pltime,
                'vltime': vltime,
            }
        )

    dns_raw = env.get('new_dhcp6_name_servers') or env.get('new_dhcp6_domain_name_servers') or ''
    domain_raw = env.get('new_dhcp6_domain_search') or env.get('new_dhcp6_domain_name') or ''

    return {
        'interface': interface,
        'reason': reason,
        'pd_new': pd_new,
        'pd_old': pd_old,
        'dns_servers': dns_raw.split() if dns_raw else [],
        'domain_search': domain_raw.split() if domain_raw else [],
    }


def _default_cmd_runner(cmd: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        out = (proc.stdout or '') + (proc.stderr or '')
        return proc.returncode, out.strip()
    except OSError as err:
        return 1, str(err)


def _default_iface_exists(ifname: str) -> bool:
    return os.path.isdir(f'/sys/class/net/{ifname}')


def _default_mac_lookup(ifname: str) -> Optional[str]:
    path = f'/sys/class/net/{ifname}/address'
    try:
        with open(path, 'r', encoding='utf-8') as f:
            mac = f.read().strip()
        return mac if _MAC_RE.match(mac) else None
    except OSError:
        return None


class SystemApplier:
    """Applies pool-derived IPv6 addresses and unreachable routes to the kernel."""

    def __init__(
        self,
        cmd_runner: Optional[Callable[[list[str]], tuple[int, str]]] = None,
        iface_exists: Optional[Callable[[str], bool]] = None,
        managed_addrs: Optional[dict[str, set[str]]] = None,
        managed_routes: Optional[set[tuple[str, Optional[str]]]] = None,
    ) -> None:
        self._run = cmd_runner or _default_cmd_runner
        self._iface_exists = iface_exists or _default_iface_exists
        self.managed_addrs: dict[str, set[str]] = {
            k: set(v) for k, v in (managed_addrs or {}).items()
        }
        self.managed_routes: set[tuple[str, Optional[str]]] = set(managed_routes or set())

    def reconcile(
        self,
        allocations: list[AllocatedEntry],
        unreachable_routes: list[tuple[str, Optional[str]]],
    ) -> list[str]:
        """Synchronize kernel IPv6 addresses and anti-loop routes with desired state."""
        errors: list[str] = []
        desired_addrs: dict[str, dict[str, tuple[int, int]]] = {}

        for entry in allocations:
            if entry.kind != 'interface' or not entry.interface or not entry.address:
                continue
            desired_addrs.setdefault(entry.interface, {})
            prev = desired_addrs[entry.interface].get(entry.address)
            vlft = max(1, int(entry.valid_lifetime))
            plft = max(0, int(entry.preferred_lifetime))
            if prev is None or plft > prev[1] or (plft == prev[1] and vlft > prev[0]):
                desired_addrs[entry.interface][entry.address] = (vlft, plft)

        # 1. Remove stale managed addresses that are no longer desired.
        for ifname in sorted(list(self.managed_addrs.keys())):
            current_set = set(self.managed_addrs[ifname])
            desired_set = set(desired_addrs.get(ifname, {}).keys())
            stale = sorted(current_set - desired_set)
            if not stale:
                continue
            if not self._iface_exists(ifname):
                # Interface is gone, forget its tracked addresses.
                self.managed_addrs[ifname] = current_set - set(stale)
                if not self.managed_addrs[ifname]:
                    self.managed_addrs.pop(ifname, None)
                continue
            for addr in stale:
                rc, out = self._run(['ip', '-6', 'addr', 'del', addr, 'dev', ifname])
                if rc != 0 and 'Cannot assign requested address' not in out and 'No such device' not in out:
                    errors.append(f'addr del {addr} dev {ifname}: {out}')
                else:
                    self.managed_addrs[ifname].discard(addr)
            if not self.managed_addrs.get(ifname):
                self.managed_addrs.pop(ifname, None)

        # 2. Add/refresh desired addresses with explicit lifetimes.
        for ifname, addr_map in sorted(desired_addrs.items()):
            if not self._iface_exists(ifname):
                continue
            for addr, (vlft, plft) in sorted(addr_map.items()):
                vlft_str = 'forever' if vlft >= INFINITY_LIFETIME else str(vlft)
                plft_str = 'forever' if plft >= INFINITY_LIFETIME else str(plft)
                rc, out = self._run([
                    'ip', '-6', 'addr', 'replace', addr, 'dev', ifname,
                    'valid_lft', vlft_str, 'preferred_lft', plft_str,
                ])
                if rc != 0:
                    errors.append(f'addr replace {addr} dev {ifname}: {out}')
                else:
                    self.managed_addrs.setdefault(ifname, set()).add(addr)

        # 3. Reconcile anti-loop unreachable routes.
        desired_routes = set(unreachable_routes)
        for prefix, vrf in sorted(self.managed_routes - desired_routes, key=lambda x: (x[0], x[1] or '')):
            cmd = ['ip', '-6', 'route', 'del', 'unreachable', prefix, 'proto', 'static',
                   'metric', str(UNREACHABLE_ROUTE_METRIC)]
            if vrf:
                cmd += ['vrf', vrf]
            rc, out = self._run(cmd)
            if rc != 0 and 'No such process' not in out and 'not found' not in out.lower():
                errors.append(f'route del unreachable {prefix}: {out}')
            else:
                self.managed_routes.discard((prefix, vrf))

        for prefix, vrf in sorted(desired_routes, key=lambda x: (x[0], x[1] or '')):
            cmd = ['ip', '-6', 'route', 'replace', 'unreachable', prefix, 'proto', 'static',
                   'metric', str(UNREACHABLE_ROUTE_METRIC)]
            if vrf:
                cmd += ['vrf', vrf]
            rc, out = self._run(cmd)
            if rc != 0:
                errors.append(f'route replace unreachable {prefix}: {out}')
            else:
                self.managed_routes.add((prefix, vrf))

        return errors


def atomic_write_json(path: str, data: dict, mode: int = 0o644) -> None:
    """Atomically write JSON data to path."""
    parent = os.path.dirname(path) or '.'
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.ipv6-pool-', dir=parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write('\n')
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_json_file(path: str, default: Optional[dict] = None) -> dict:
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, dict) else (default if default is not None else {})
    except (OSError, ValueError):
        return default if default is not None else {}


class PoolClient:
    """Simple newline-delimited JSON RPC client for vyos-ipv6-poold."""

    def __init__(self, socket_path: str = CONTROL_SOCKET, timeout: float = 5.0) -> None:
        self.socket_path = socket_path
        self.timeout = timeout

    def call(self, action: str, payload: Optional[dict] = None) -> dict:
        req = {'action': action, 'payload': payload or {}}
        data = (json.dumps(req) + '\n').encode('utf-8')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            sock.sendall(data)
            chunks: list[bytes] = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                if b'\n' in chunk:
                    break
        raw = b''.join(chunks).decode('utf-8', errors='replace').strip()
        if not raw:
            return {'ok': False, 'error': 'Empty response from vyos-ipv6-poold'}
        return json.loads(raw)


def notify_poold(
    action: str,
    payload: Optional[dict] = None,
    socket_path: str = CONTROL_SOCKET,
    timeout: float = 5.0,
) -> Optional[dict]:
    """Send an RPC request to vyos-ipv6-poold, returning None if daemon is unavailable."""
    if not os.path.exists(socket_path):
        return None
    try:
        return PoolClient(socket_path=socket_path, timeout=timeout).call(action, payload)
    except OSError:
        return None


def notify_poold_reload(socket_path: str = CONTROL_SOCKET) -> bool:
    """Trigger a config reload in vyos-ipv6-poold if it is running."""
    resp = notify_poold('reload_config', {}, socket_path=socket_path)
    return bool(resp and resp.get('ok'))


def uses_dhcpv6_pool(config: dict) -> bool:
    """Return True if any DHCPv6-PD instance on the interface targets a named pool."""
    if not isinstance(config, dict):
        return False
    pd_dict = (config.get('dhcpv6_options') or {}).get('pd')
    if not isinstance(pd_dict, dict):
        return False
    for pd_conf in pd_dict.values():
        if isinstance(pd_conf, dict) and pd_conf.get('pool'):
            return True
    return False


def _walk_interfaces(interfaces_dict: dict) -> list[tuple[str, dict]]:
    """Yield (ifname, iface_config) across all interface sections and VLAN subinterfaces."""
    out: list[tuple[str, dict]] = []
    if not isinstance(interfaces_dict, dict):
        return out
    for section_dict in interfaces_dict.values():
        if not isinstance(section_dict, dict):
            continue
        for ifname, ifconf in section_dict.items():
            if not isinstance(ifconf, dict):
                continue
            out.append((ifname, ifconf))
            for vif_id, vif_conf in (ifconf.get('vif') or {}).items():
                if not isinstance(vif_conf, dict):
                    continue
                vif_name = f'{ifname}.{vif_id}'
                out.append((vif_name, vif_conf))
            for vif_s_id, vif_s_conf in (ifconf.get('vif_s') or {}).items():
                if not isinstance(vif_s_conf, dict):
                    continue
                vif_s_name = f'{ifname}.{vif_s_id}'
                out.append((vif_s_name, vif_s_conf))
                for vif_c_id, vif_c_conf in (vif_s_conf.get('vif_c') or {}).items():
                    if not isinstance(vif_c_conf, dict):
                        continue
                    out.append((f'{vif_s_name}.{vif_c_id}', vif_c_conf))
    return out


def collect_pool_config(conf) -> tuple[dict[str, PoolSpec], list[AllocationRequest]]:
    """Read system ipv6-pool definitions and all interface from-pool consumers from VyOS config."""
    specs: dict[str, PoolSpec] = {}
    requests: list[AllocationRequest] = []

    pool_cfg = conf.get_config_dict(
        ['system', 'ipv6-pool'],
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
        with_recursive_defaults=True,
    ) or {}

    for pool_name, pcfg in pool_cfg.items():
        if not isinstance(pcfg, dict):
            continue
        raw_prefixes = pcfg.get('prefix') or []
        if isinstance(raw_prefixes, str):
            raw_prefixes = [raw_prefixes]
        specs[pool_name] = PoolSpec(
            name=pool_name,
            default_prefix_length=int(pcfg.get('prefix_length', DEFAULT_PREFIX_LENGTH)),
            static_prefixes=tuple(raw_prefixes),
            deprecate_old_prefix=int(pcfg.get('deprecate_old_prefix', DEFAULT_DEPRECATE_SECONDS)),
            unreachable_route=('no_unreachable_route' not in pcfg),
            description=str(pcfg.get('description', '')),
        )

    interfaces_cfg = conf.get_config_dict(
        ['interfaces'],
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
    ) or {}

    for ifname, ifconf in _walk_interfaces(interfaces_cfg):
        vrf = ifconf.get('vrf')

        # Auto-register implicit pool specs referenced by dhcpv6-options pd <N> pool <name>.
        pd_dict = (ifconf.get('dhcpv6_options') or {}).get('pd') or {}
        if isinstance(pd_dict, dict):
            for pd_conf in pd_dict.values():
                if not isinstance(pd_conf, dict):
                    continue
                pool_name = pd_conf.get('pool')
                if pool_name and pool_name not in specs:
                    specs[pool_name] = PoolSpec(
                        name=pool_name,
                        default_prefix_length=int(
                            pd_conf.get('pool_prefix_length', DEFAULT_PREFIX_LENGTH)
                        ),
                    )

        # Collect interface ipv6 address from-pool <pool> consumers.
        from_pool_dict = ((ifconf.get('ipv6') or {}).get('address') or {}).get('from_pool') or {}
        if isinstance(from_pool_dict, dict):
            for pool_name, fp_cfg in from_pool_dict.items():
                if not isinstance(fp_cfg, dict):
                    fp_cfg = {}
                requests.append(
                    AllocationRequest(
                        consumer_id=f'iface:{ifname}:{pool_name}',
                        pool_name=pool_name,
                        prefix_length=(
                            int(fp_cfg['prefix_length'])
                            if fp_cfg.get('prefix_length') is not None
                            else None
                        ),
                        subnet_id=(
                            int(fp_cfg['subnet_id'])
                            if fp_cfg.get('subnet_id') is not None
                            else None
                        ),
                        address=fp_cfg.get('address'),
                        eui64=('eui64' in fp_cfg),
                        interface=ifname,
                        vrf=vrf,
                        kind='interface',
                    )
                )

    # Track interface consumers so Kea can reuse an interface's allocated subnet when present.
    iface_pool_keys = {
        (req.interface, req.pool_name)
        for req in requests
        if req.kind == 'interface' and req.interface
    }

    # Scan Kea DHCPv6 server configs (default VRF and named VRFs) for kea-subnet / kea-pd requests.
    dhcpv6_contexts: list[tuple[Optional[str], list[str]]] = [
        (None, ['service', 'dhcpv6-server']),
    ]
    vrf_cfg = conf.get_config_dict(
        ['vrf', 'name'],
        key_mangling=('-', '_'),
        get_first_key=True,
        no_tag_node_value_mangle=True,
    ) or {}
    for vrf_name in vrf_cfg.keys():
        dhcpv6_contexts.append((vrf_name, ['vrf', 'name', vrf_name, 'service', 'dhcpv6-server']))

    for vrf_name, base_path in dhcpv6_contexts:
        if not conf.exists(base_path):
            continue
        dhcpv6_cfg = conf.get_config_dict(
            base_path,
            key_mangling=('-', '_'),
            get_first_key=True,
            no_tag_node_value_mangle=True,
            with_recursive_defaults=True,
        ) or {}
        vrf_prefix = f'{vrf_name}:' if vrf_name else ''
        for net_name, net_cfg in (dhcpv6_cfg.get('shared_network_name') or {}).items():
            if not isinstance(net_cfg, dict) or 'disable' in net_cfg:
                continue
            for pool_name, fp_cfg in (net_cfg.get('from_pool') or {}).items():
                if not isinstance(fp_cfg, dict):
                    continue
                if pool_name not in specs:
                    specs[pool_name] = PoolSpec(name=pool_name)
                ifname = fp_cfg.get('interface')
                # Standalone Kea subnet allocation when not reusing an existing interface from-pool subnet.
                if fp_cfg.get('pool_subnet_id') is not None or not (
                    ifname and (ifname, pool_name) in iface_pool_keys
                ):
                    requests.append(
                        AllocationRequest(
                            consumer_id=f'kea-subnet:{vrf_prefix}{net_name}:{pool_name}',
                            pool_name=pool_name,
                            prefix_length=None,
                            subnet_id=(
                                int(fp_cfg['pool_subnet_id'])
                                if fp_cfg.get('pool_subnet_id') is not None
                                else None
                            ),
                            interface=ifname,
                            vrf=vrf_name,
                            kind='kea-subnet',
                        )
                    )
                # Downstream DHCPv6-PD delegation block carved from the pool.
                pd_cfg = fp_cfg.get('prefix_delegation')
                if isinstance(pd_cfg, dict) and pd_cfg.get('prefix_length') is not None:
                    requests.append(
                        AllocationRequest(
                            consumer_id=f'kea-pd:{vrf_prefix}{net_name}:{pool_name}',
                            pool_name=pool_name,
                            prefix_length=int(pd_cfg['prefix_length']),
                            subnet_id=(
                                int(pd_cfg['pool_subnet_id'])
                                if pd_cfg.get('pool_subnet_id') is not None
                                else None
                            ),
                            interface=ifname,
                            vrf=vrf_name,
                            kind='kea-pd',
                        )
                    )

    return specs, requests


def has_router_advert_from_pool(rtradv: Optional[dict]) -> bool:
    """Return True if any router-advert interface configures from-pool."""
    if not isinstance(rtradv, dict):
        return False
    for iface_cfg in (rtradv.get('interface') or {}).values():
        if isinstance(iface_cfg, dict) and iface_cfg.get('from_pool'):
            return True
    return False


def has_kea6_from_pool(dhcpv6: Optional[dict]) -> bool:
    """Return True if any DHCPv6 server shared-network configures from-pool."""
    if not isinstance(dhcpv6, dict):
        return False
    for net_cfg in (dhcpv6.get('shared_network_name') or {}).values():
        if isinstance(net_cfg, dict) and net_cfg.get('from_pool'):
            return True
    return False


def _ra_lifetime_value(configured: Optional[str | int], remaining: int, default_str: str) -> str:
    cfg_raw = default_str if configured is None else str(configured).strip().lower()
    if cfg_raw == 'infinity':
        if remaining >= INFINITY_LIFETIME:
            return 'infinity'
        return str(max(0, int(remaining)))
    cfg_int = int(cfg_raw)
    if remaining >= INFINITY_LIFETIME:
        return str(cfg_int)
    return str(min(cfg_int, max(0, int(remaining))))


def expand_router_advert_config(rtradv: dict, pool_state: Optional[dict]) -> dict:
    """Expand service router-advert from-pool entries into concrete radvd prefix dicts.

    Active pool allocations receive configured lifetimes capped by remaining lease
    lifetimes. Deprecated pool allocations are emitted with preferred-lifetime 0 and
    deprecate-prefix enabled (RFC 9096) to prevent stale IPv6 blackholes after renumbering.
    """
    out = deepcopy(rtradv or {})
    allocations = (pool_state or {}).get('allocations') or []

    for iface, iface_cfg in (out.get('interface') or {}).items():
        if not isinstance(iface_cfg, dict):
            continue
        from_pool_dict = iface_cfg.get('from_pool')
        if not isinstance(from_pool_dict, dict) or not from_pool_dict:
            continue

        prefix_map = iface_cfg.setdefault('prefix', {})

        for pool_name, fp_opts in from_pool_dict.items():
            if not isinstance(fp_opts, dict):
                fp_opts = {}
            cfg_valid = fp_opts.get('valid_lifetime', '86400')
            cfg_pref = fp_opts.get('preferred_lifetime', '14400')
            cfg_valid_int = (
                INFINITY_LIFETIME if str(cfg_valid).lower() == 'infinity' else int(cfg_valid)
            )

            matching = [
                a for a in allocations
                if isinstance(a, dict)
                and a.get('kind') == 'interface'
                and a.get('interface') == iface
                and a.get('pool_name') == pool_name
                and a.get('subnet')
            ]

            # Process active allocations first so manual/active entries always win.
            for alloc in matching:
                if alloc.get('deprecated'):
                    continue
                subnet = str(alloc['subnet'])
                if subnet in prefix_map:
                    continue
                rem_valid = int(alloc.get('valid_lifetime', INFINITY_LIFETIME))
                rem_pref = int(alloc.get('preferred_lifetime', INFINITY_LIFETIME))
                valid_str = _ra_lifetime_value(cfg_valid, max(1, rem_valid), '86400')
                pref_str = _ra_lifetime_value(cfg_pref, max(0, rem_pref), '14400')
                if valid_str != 'infinity' and pref_str != 'infinity':
                    if int(valid_str) < int(pref_str):
                        pref_str = valid_str

                entry: dict = {
                    'valid_lifetime': valid_str,
                    'preferred_lifetime': pref_str,
                }
                for flag in (
                    'no_autonomous_flag',
                    'no_on_link_flag',
                    'deprecate_prefix',
                    'decrement_lifetime',
                ):
                    if flag in fp_opts:
                        entry[flag] = fp_opts[flag]
                prefix_map[subnet] = entry

            # Emit RFC 9096 deprecation entries for old prefixes still in grace period.
            for alloc in matching:
                if not alloc.get('deprecated'):
                    continue
                subnet = str(alloc['subnet'])
                if subnet in prefix_map:
                    continue
                rem_valid = max(1, int(alloc.get('valid_lifetime', 60)))
                grace_valid = min(cfg_valid_int, rem_valid)
                if grace_valid < 60 and rem_valid >= 60:
                    grace_valid = 60
                entry = {
                    'valid_lifetime': str(max(1, grace_valid)),
                    'preferred_lifetime': '0',
                    'deprecate_prefix': {},
                }
                for flag in ('no_autonomous_flag', 'no_on_link_flag'):
                    if flag in fp_opts:
                        entry[flag] = fp_opts[flag]
                prefix_map[subnet] = entry

    return out


def expand_kea6_config(
    dhcpv6: dict,
    pool_state: Optional[dict],
    vrf: Optional[str] = None,
) -> tuple[dict, int]:
    """Expand service dhcpv6-server from-pool entries into concrete Kea subnet dicts.

    Returns (expanded_dhcpv6, resolved_subnet_count).
    """
    out = deepcopy(dhcpv6 or {})
    allocations = (pool_state or {}).get('allocations') or []
    vrf_prefix = f'{vrf}:' if vrf else ''
    resolved_count = 0

    shared_nets = out.get('shared_network_name') or {}
    empty_dynamic_nets: list[str] = []

    for net_name, net_cfg in shared_nets.items():
        if not isinstance(net_cfg, dict) or 'disable' in net_cfg:
            continue

        subnet_map = net_cfg.setdefault('subnet', {})
        resolved_count += len(subnet_map)

        from_pool_dict = net_cfg.get('from_pool') or {}
        if not isinstance(from_pool_dict, dict) or not from_pool_dict:
            continue

        for pool_name, fp_cfg in from_pool_dict.items():
            if not isinstance(fp_cfg, dict):
                continue

            ifname = fp_cfg.get('interface')
            alloc = None
            if ifname and fp_cfg.get('pool_subnet_id') is None:
                alloc = next(
                    (
                        a for a in allocations
                        if isinstance(a, dict)
                        and not a.get('deprecated')
                        and a.get('kind') == 'interface'
                        and a.get('interface') == ifname
                        and a.get('pool_name') == pool_name
                        and a.get('subnet')
                    ),
                    None,
                )
            if alloc is None:
                consumer_id = f'kea-subnet:{vrf_prefix}{net_name}:{pool_name}'
                alloc = next(
                    (
                        a for a in allocations
                        if isinstance(a, dict)
                        and not a.get('deprecated')
                        and a.get('kind') == 'kea-subnet'
                        and a.get('consumer_id') == consumer_id
                        and a.get('subnet')
                    ),
                    None,
                )
            if alloc is None:
                continue

            subnet_net = IPv6Network(str(alloc['subnet']), strict=False)
            subnet_str = str(subnet_net)
            subnet_cfg: dict = {
                'subnet_id': str(fp_cfg['subnet_id']),
            }
            if ifname:
                subnet_cfg['interface'] = ifname
            if 'option' in fp_cfg:
                subnet_cfg['option'] = deepcopy(fp_cfg['option'])
            if 'lease_time' in fp_cfg:
                subnet_cfg['lease_time'] = deepcopy(fp_cfg['lease_time'])
            if 'dynamic_dns_update' in fp_cfg:
                subnet_cfg['dynamic_dns_update'] = deepcopy(fp_cfg['dynamic_dns_update'])

            if 'range' in fp_cfg:
                ranges_out: dict = {}
                for rname, rcfg in fp_cfg['range'].items():
                    if not isinstance(rcfg, dict):
                        continue
                    start_int, _ = parse_suffix_and_prefixlen(
                        rcfg['start'], subnet_net.prefixlen
                    )
                    stop_int, _ = parse_suffix_and_prefixlen(
                        rcfg['stop'], subnet_net.prefixlen
                    )
                    r_out: dict = {
                        'start': str(IPv6Address(int(subnet_net.network_address) | start_int)),
                        'stop': str(IPv6Address(int(subnet_net.network_address) | stop_int)),
                    }
                    if 'option' in rcfg:
                        r_out['option'] = deepcopy(rcfg['option'])
                    ranges_out[rname] = r_out
                if ranges_out:
                    subnet_cfg['range'] = ranges_out

            if 'static_mapping' in fp_cfg:
                mappings_out: dict = {}
                for host, hcfg in fp_cfg['static_mapping'].items():
                    if not isinstance(hcfg, dict):
                        continue
                    m_out: dict = {}
                    for key in ('disable', 'mac', 'duid', 'option', 'ipv6_prefix'):
                        if key in hcfg:
                            m_out[key] = deepcopy(hcfg[key])
                    addrs: list[str] = []
                    if 'ipv6_address' in hcfg:
                        raw_addrs = hcfg['ipv6_address']
                        if isinstance(raw_addrs, str):
                            addrs.append(raw_addrs)
                        else:
                            addrs.extend(raw_addrs)
                    if 'suffix' in hcfg:
                        raw_suffixes = hcfg['suffix']
                        suffix_list = [raw_suffixes] if isinstance(raw_suffixes, str) else list(raw_suffixes)
                        for sfx in suffix_list:
                            host_int, _ = parse_suffix_and_prefixlen(sfx, subnet_net.prefixlen)
                            addrs.append(str(IPv6Address(int(subnet_net.network_address) | host_int)))
                    if addrs:
                        m_out['ipv6_address'] = addrs
                    mappings_out[host] = m_out
                if mappings_out:
                    subnet_cfg['static_mapping'] = mappings_out

            pd_cfg = fp_cfg.get('prefix_delegation')
            if isinstance(pd_cfg, dict) and pd_cfg.get('delegated_length') is not None:
                pd_consumer_id = f'kea-pd:{vrf_prefix}{net_name}:{pool_name}'
                pd_alloc = next(
                    (
                        a for a in allocations
                        if isinstance(a, dict)
                        and not a.get('deprecated')
                        and a.get('kind') == 'kea-pd'
                        and a.get('consumer_id') == pd_consumer_id
                        and a.get('subnet')
                    ),
                    None,
                )
                if pd_alloc is not None:
                    pd_net = IPv6Network(str(pd_alloc['subnet']), strict=False)
                    subnet_cfg['prefix_delegation'] = {
                        'prefix': {
                            str(pd_net.network_address): {
                                'prefix_length': str(pd_net.prefixlen),
                                'delegated_length': str(pd_cfg['delegated_length']),
                            }
                        }
                    }

            subnet_map[subnet_str] = subnet_cfg
            resolved_count += 1

        if not subnet_map:
            empty_dynamic_nets.append(net_name)

    for net_name in empty_dynamic_nets:
        shared_nets.pop(net_name, None)

    return out, resolved_count


IPV6_NFT_TABLES = ('ip6 vyos_filter', 'ip6 vyos_mangle', 'ip6 raw', 'ip6 vyos_nat')


def _pool_parent_prefixes(
    pool_data: dict,
    include_deprecated: bool,
) -> list[IPv6Network]:
    prefixes: list[IPv6Network] = []
    for pfx in (pool_data.get('prefixes') or []):
        if not isinstance(pfx, dict) or not pfx.get('prefix'):
            continue
        if pfx.get('deprecated') and not include_deprecated:
            continue
        try:
            prefixes.append(IPv6Network(str(pfx['prefix']), strict=False))
        except ValueError:
            continue
    return prefixes


def resolve_firewall_pool_group_elements(
    group_cfg: dict,
    pool_state: Optional[dict],
) -> list[str]:
    """Resolve a firewall group ipv6-pool-group definition into IPv6 prefixes/addresses."""
    if not isinstance(group_cfg, dict):
        return []

    pools_map = (pool_state or {}).get('pools') or {}
    allocations = (pool_state or {}).get('allocations') or []
    include_deprecated = 'include_deprecated' in group_cfg
    elements: set[str] = set()

    for pool_name, pcfg in (group_cfg.get('pool') or {}).items():
        if not isinstance(pcfg, dict):
            pcfg = {}
        iface = pcfg.get('interface')
        subnet_id = pcfg.get('subnet_id')
        raw_suffixes = pcfg.get('suffix')
        if raw_suffixes is None:
            suffix_list: list[str] = []
        elif isinstance(raw_suffixes, str):
            suffix_list = [raw_suffixes]
        else:
            suffix_list = list(raw_suffixes)

        pool_data = pools_map.get(pool_name) or {}
        parent_prefixes = _pool_parent_prefixes(pool_data, include_deprecated)
        default_plen = int(
            ((pool_data.get('spec') or {}).get('default_prefix_length', DEFAULT_PREFIX_LENGTH))
        )

        # Case A: whole pool prefixes (no interface, no subnet_id, no suffix)
        if not iface and subnet_id is None and not suffix_list:
            for net in parent_prefixes:
                elements.add(str(net))
            continue

        # Gather target subnets for Case B (interface / subnet-id) and Case C (suffix)
        target_subnets: list[IPv6Network] = []
        if iface or subnet_id is not None:
            for alloc in allocations:
                if not isinstance(alloc, dict) or alloc.get('pool_name') != pool_name:
                    continue
                if alloc.get('deprecated') and not include_deprecated:
                    continue
                # When selecting an interface's subnet, ignore downstream Kea PD
                # blocks that merely listen on that same interface.
                if iface and subnet_id is None and alloc.get('kind') == 'kea-pd':
                    continue
                if iface and alloc.get('interface') != iface:
                    continue
                if subnet_id is not None:
                    if alloc.get('subnet_id') is None or int(alloc['subnet_id']) != int(subnet_id):
                        continue
                if alloc.get('subnet'):
                    try:
                        target_subnets.append(IPv6Network(str(alloc['subnet']), strict=False))
                    except ValueError:
                        continue

            # If subnet-id is specified without interface and has no active allocation yet,
            # derive the subnet directly from parent prefixes so rules work on unused slots.
            if not target_subnets and subnet_id is not None and not iface:
                slot = int(subnet_id)
                for parent in parent_prefixes:
                    if default_plen < parent.prefixlen or default_plen > 128:
                        continue
                    max_slots = 1 << (default_plen - parent.prefixlen)
                    if 0 <= slot < max_slots:
                        block_size = 1 << (128 - default_plen)
                        target_subnets.append(
                            IPv6Network((int(parent.network_address) + slot * block_size, default_plen))
                        )
        else:
            target_subnets = list(parent_prefixes)

        # Case B: subnets only
        if not suffix_list:
            for net in target_subnets:
                elements.add(str(net))
            continue

        # Case C: specific host suffixes combined with target subnets
        for net in target_subnets:
            for sfx in suffix_list:
                try:
                    host_int, _ = parse_suffix_and_prefixlen(sfx, net.prefixlen)
                except ValueError:
                    continue
                elements.add(str(IPv6Address(int(net.network_address) | host_int)))

    return sorted(elements)


def populate_firewall_pool_groups(
    firewall_cfg: dict,
    pool_state: Optional[dict],
) -> dict:
    """Attach resolved_elements to each firewall group ipv6-pool-group entry."""
    pool_groups = ((firewall_cfg or {}).get('group') or {}).get('ipv6_pool_group')
    if not isinstance(pool_groups, dict):
        return firewall_cfg

    for group_cfg in pool_groups.values():
        if isinstance(group_cfg, dict):
            group_cfg['resolved_elements'] = resolve_firewall_pool_group_elements(
                group_cfg, pool_state
            )
    return firewall_cfg


def build_nft_pool_group_commands(
    firewall_cfg: dict,
    pool_state: Optional[dict],
    valid_sets: list[tuple[str, str]],
) -> str:
    """Build an atomic nftables script refreshing all IP6P_* sets across IPv6 tables."""
    pool_groups = ((firewall_cfg or {}).get('group') or {}).get('ipv6_pool_group') or {}
    if not isinstance(pool_groups, dict) or not pool_groups:
        return ''

    valid_set_lookup = set(valid_sets)
    lines: list[str] = []

    for group_name, group_cfg in sorted(pool_groups.items()):
        if not isinstance(group_cfg, dict):
            continue
        set_name = f'IP6P_{group_name}'
        elements = resolve_firewall_pool_group_elements(group_cfg, pool_state)
        for table in IPV6_NFT_TABLES:
            if (table, set_name) not in valid_set_lookup:
                continue
            lines.append(f'flush set {table} {set_name}')
            if elements:
                lines.append(f'add element {table} {set_name} {{ {", ".join(elements)} }}')

    return ('\n'.join(lines) + '\n') if lines else ''
