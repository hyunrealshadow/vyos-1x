# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library.  If not, see <http://www.gnu.org/licenses/>.

"""VyOS service disk (/srv) management library.

Provides pure validation/rendering helpers and runtime systemd reconciliation
without ever modifying /etc/fstab or /etc/systemd/system, keeping
`add system image` upgrades and rollbacks completely clean.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from vyos.defaults import directories
from vyos.defaults import podman_mount_program

SERVICE_DISK_MOUNTPOINT = '/srv'
SERVICE_DISK_MOUNT_UNIT = 'srv.mount'
SERVICE_DISK_SUBDIRS = ('apps', 'containers', 'systemd', 'localui', 'coredump')
SERVICE_DISK_CONTAINERS_DIR = '/srv/containers'
SERVICE_DISK_COREDUMP_DIR = '/srv/coredump'
SERVICE_DISK_SYSTEMD_DIR = '/srv/systemd'

SYSTEMD_COREDUMP_DIR = '/var/lib/systemd/coredump'
COREDUMP_MOUNT_UNIT = 'var-lib-systemd-coredump.mount'

RUNTIME_SYSTEMD_DIR = '/run/systemd/system'
RUNTIME_QUADLET_DIR = '/run/containers/systemd'
LIB_SYSTEMD_DIR = '/lib/systemd/system'

STATE_DIR = '/run/vyos-service-disk'
STATE_FILE = '/run/vyos-service-disk/state.json'
DROPIN_FILENAME = '99-vyos-service-disk.conf'
STORAGE_CONF_PATH = '/etc/containers/storage.conf'

SUPPORTED_FS_TYPES = ('auto', 'ext4', 'xfs', 'btrfs')
SUPPORTED_UNIT_SUFFIXES = ('.service', '.timer', '.socket', '.path', '.target')
SUPPORTED_QUADLET_SUFFIXES = ('.container', '.network', '.pod', '.volume')
QUADLET_START_SUFFIXES = ('.container', '.pod')

_UUID_RE = re.compile(r'^[0-9A-Fa-f-]+$')
_LABEL_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_OPTIONS_RE = re.compile(r'^[A-Za-z0-9_,=.:/-]+$')


def _default_warn(message: str) -> None:
    try:
        from vyos.base import Warning as VyosWarning
        VyosWarning(message)
    except Exception:
        print(f'WARNING: {message}', file=sys.stderr)


def _default_runner(cmd: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, proc.stdout or '', proc.stderr or ''
    except OSError as err:
        return 127, '', str(err)


def _as_list(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def _validate_unit_name(name: str, field_name: str) -> None:
    if not name or '/' in name or '\\' in name or '..' in name:
        raise ValueError(f'Invalid {field_name} "{name}": must be a plain unit filename')
    if not name.endswith(SUPPORTED_UNIT_SUFFIXES):
        allowed = ', '.join(SUPPORTED_UNIT_SUFFIXES)
        raise ValueError(
            f'Invalid {field_name} "{name}": must end with one of {allowed}'
        )


def validate_service_disk_config(cfg: dict) -> None:
    """Validate `system storage service-disk` configuration dict."""
    if not cfg:
        return

    sources = [k for k in ('uuid', 'label', 'partuuid') if cfg.get(k)]
    if len(sources) == 0:
        raise ValueError('One of "uuid", "label", or "partuuid" must be configured')
    if len(sources) > 1:
        raise ValueError(
            f'Only one of "uuid", "label", or "partuuid" may be configured (got {", ".join(sources)})'
        )

    if cfg.get('uuid') and not _UUID_RE.match(str(cfg['uuid'])):
        raise ValueError(f'Invalid service-disk uuid "{cfg["uuid"]}"')
    if cfg.get('partuuid') and not _UUID_RE.match(str(cfg['partuuid'])):
        raise ValueError(f'Invalid service-disk partuuid "{cfg["partuuid"]}"')
    if cfg.get('label') and not _LABEL_RE.match(str(cfg['label'])):
        raise ValueError(f'Invalid service-disk label "{cfg["label"]}"')

    fs_type = str(cfg.get('fs_type', 'auto'))
    if fs_type not in SUPPORTED_FS_TYPES:
        allowed = ', '.join(SUPPORTED_FS_TYPES)
        raise ValueError(f'Invalid fs-type "{fs_type}": must be one of {allowed}')

    options = cfg.get('options')
    if options is not None and str(options) != '' and not _OPTIONS_RE.match(str(options)):
        raise ValueError(f'Invalid mount options "{options}"')

    systemd_cfg = cfg.get('systemd') or {}
    if systemd_cfg:
        for field_name in ('unit', 'exclude', 'before_router'):
            for name in _as_list(systemd_cfg.get(field_name)):
                _validate_unit_name(name, field_name.replace('_', '-'))


def source_udev_path(cfg: dict) -> tuple[str, str, str]:
    """Return `(kind, value, udev_path)` for the configured disk identifier."""
    if cfg.get('uuid'):
        val = str(cfg['uuid'])
        return 'uuid', val, f'/dev/disk/by-uuid/{val}'
    if cfg.get('label'):
        val = str(cfg['label'])
        return 'label', val, f'/dev/disk/by-label/{val}'
    if cfg.get('partuuid'):
        val = str(cfg['partuuid'])
        return 'partuuid', val, f'/dev/disk/by-partuuid/{val}'
    raise ValueError('No service-disk source identifier (uuid, label, partuuid) configured')


def resolve_source_device(cfg: dict, runner=None) -> str | None:
    """Resolve the configured UUID/LABEL/PARTUUID to a usable device path."""
    kind, val, udev_path = source_udev_path(cfg)
    if os.path.exists(udev_path):
        return udev_path

    run_cmd = runner or _default_runner
    if kind == 'uuid':
        cmd = ['blkid', '-U', val]
    elif kind == 'label':
        cmd = ['blkid', '-L', val]
    else:
        cmd = ['blkid', '-t', f'PARTUUID={val}', '-o', 'device']

    rc, stdout, _ = run_cmd(cmd)
    if rc == 0:
        for line in stdout.splitlines():
            dev = line.strip()
            if dev and os.path.exists(dev):
                return dev
    return None


def normalize_mount_options(options: str | None) -> str:
    """Normalize mount options, always enforcing `nofail` and device timeout."""
    raw = str(options).strip() if options else 'defaults,noatime'
    parts: list[str] = []
    seen: set[str] = set()
    has_timeout = False

    for item in raw.split(','):
        opt = item.strip()
        if not opt:
            continue
        if opt.startswith('x-systemd.device-timeout='):
            has_timeout = True
        if opt not in seen:
            seen.add(opt)
            parts.append(opt)

    if 'nofail' not in seen:
        parts.append('nofail')
    if not has_timeout:
        parts.append('x-systemd.device-timeout=15s')
    return ','.join(parts)


def render_srv_mount_unit(
    what: str,
    fs_type: str = 'auto',
    options: str | None = None,
) -> str:
    """Render systemd `srv.mount` unit content."""
    norm_opts = normalize_mount_options(options)
    lines = [
        '### Autogenerated by VyOS service-disk ###',
        '[Unit]',
        'Description=VyOS Service Disk (/srv)',
        'DefaultDependencies=no',
        'After=local-fs-pre.target',
        'Before=umount.target',
        'Conflicts=umount.target',
        '',
        '[Mount]',
        f'What={what}',
        f'Where={SERVICE_DISK_MOUNTPOINT}',
    ]
    if fs_type and fs_type != 'auto':
        lines.append(f'Type={fs_type}')
    lines.extend([
        f'Options={norm_opts}',
        'TimeoutSec=15s',
        '',
        '[Install]',
        'WantedBy=local-fs.target',
        '',
    ])
    return '\n'.join(lines)


def render_coredump_mount_unit(
    source_dir: str = SERVICE_DISK_COREDUMP_DIR,
    target_dir: str = SYSTEMD_COREDUMP_DIR,
) -> str:
    """Render systemd bind-mount unit redirecting coredumps to `/srv/coredump`."""
    return '\n'.join([
        '### Autogenerated by VyOS service-disk ###',
        '[Unit]',
        'Description=VyOS Service Disk Coredump Storage (/srv/coredump)',
        'DefaultDependencies=no',
        f'Requires={SERVICE_DISK_MOUNT_UNIT}',
        f'After={SERVICE_DISK_MOUNT_UNIT}',
        'Before=umount.target',
        'Conflicts=umount.target',
        '',
        '[Mount]',
        f'What={source_dir}',
        f'Where={target_dir}',
        'Type=none',
        'Options=bind',
        '',
    ])


def is_template_unit(name: str) -> bool:
    """Return True if unit name is a systemd template unit (e.g. worker@.service)."""
    return '@.' in name


def discover_srv_systemd_files(systemd_dir: str = SERVICE_DISK_SYSTEMD_DIR) -> dict:
    """Non-recursively discover systemd units, quadlets, and `.d` drop-in dirs."""
    result = {'units': [], 'quadlets': [], 'dropin_dirs': []}
    if not os.path.isdir(systemd_dir):
        return result

    base_real = os.path.realpath(systemd_dir)
    for entry in sorted(os.listdir(systemd_dir)):
        if entry.startswith('.'):
            continue
        full_path = os.path.join(systemd_dir, entry)
        if os.path.islink(full_path):
            target_real = os.path.realpath(full_path)
            if not os.path.exists(target_real):
                continue
            try:
                if os.path.commonpath([base_real, target_real]) != base_real:
                    continue
            except ValueError:
                continue

        if os.path.isdir(full_path):
            if entry.endswith('.d'):
                stem = entry[:-2]
                if stem.endswith(SUPPORTED_UNIT_SUFFIXES):
                    result['dropin_dirs'].append(entry)
            continue

        if not os.path.isfile(full_path):
            continue

        if entry.endswith(SUPPORTED_UNIT_SUFFIXES):
            result['units'].append(entry)
        elif entry.endswith(SUPPORTED_QUADLET_SUFFIXES):
            result['quadlets'].append(entry)

    return result


def _quadlet_service_name(filename: str) -> str:
    stem, _ = os.path.splitext(filename)
    return f'{stem}.service'


def _is_quadlet_excluded(filename: str, exclude: set[str]) -> bool:
    if filename in exclude:
        return True
    stem, ext = os.path.splitext(filename)
    if ext in QUADLET_START_SUFFIXES and f'{stem}.service' in exclude:
        return True
    return False


def select_active_units(discovered: dict, systemd_cfg: dict | None) -> dict:
    """Compute units/quadlets/drop-ins to link and concrete units to start."""
    cfg = systemd_cfg or {}
    auto_load = 'auto_load' in cfg and bool(cfg.get('auto_load') is not False)
    explicit_units = set(_as_list(cfg.get('unit')))
    exclude = set(_as_list(cfg.get('exclude')))

    discovered_units = list(discovered.get('units') or [])
    discovered_quadlets = list(discovered.get('quadlets') or [])
    discovered_dropins = list(discovered.get('dropin_dirs') or [])

    link_units = sorted(u for u in discovered_units if u not in exclude)
    link_unit_set = set(link_units)

    link_quadlets = sorted(
        q for q in discovered_quadlets if not _is_quadlet_excluded(q, exclude)
    )

    link_dropins = sorted(
        d for d in discovered_dropins if d[:-2] not in exclude
    )

    # Identify companion foo.service units triggered by foo.timer or foo.socket
    triggered_services: set[str] = set()
    for unit_name in link_unit_set:
        if unit_name.endswith('.timer'):
            triggered_services.add(unit_name[:-len('.timer')] + '.service')
        elif unit_name.endswith('.socket'):
            triggered_services.add(unit_name[:-len('.socket')] + '.service')

    start_set: set[str] = set()
    if auto_load:
        for unit_name in link_units:
            if is_template_unit(unit_name):
                continue
            if unit_name in triggered_services:
                continue
            start_set.add(unit_name)
        for q_name in link_quadlets:
            if q_name.endswith(QUADLET_START_SUFFIXES):
                svc_name = _quadlet_service_name(q_name)
                if svc_name not in exclude:
                    start_set.add(svc_name)

    for unit_name in explicit_units:
        if unit_name not in exclude:
            start_set.add(unit_name)

    return {
        'link_units': link_units,
        'link_quadlets': link_quadlets,
        'link_dropins': link_dropins,
        'start_units': sorted(start_set),
    }


def render_unit_dropin(wait_for_router: bool = True) -> str:
    """Render runtime drop-in binding a service-disk unit to `srv.mount`."""
    after = ['srv.mount']
    if wait_for_router:
        after.extend(['vyos-router.service', 'network-online.target'])
    return '\n'.join([
        '### Autogenerated by VyOS service-disk ###',
        '[Unit]',
        f'Requires={SERVICE_DISK_MOUNT_UNIT}',
        f'After={" ".join(after)}',
        '',
    ])


def _empty_state() -> dict:
    return {
        'source': None,
        'resolved_device': None,
        'fs_type': 'auto',
        'options': 'defaults,noatime',
        'mounted': False,
        'container_storage': False,
        'coredump_storage': False,
        'link_units': [],
        'link_quadlets': [],
        'link_dropins': [],
        'dropin_files': [],
        'start_units': [],
        'before_router': [],
    }


def load_state(state_file: str = STATE_FILE) -> dict:
    """Load persisted runtime state from `/run/vyos-service-disk/state.json`."""
    if not os.path.exists(state_file):
        return _empty_state()
    try:
        with open(state_file, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            return _empty_state()
        merged = _empty_state()
        merged.update(data)
        return merged
    except (OSError, json.JSONDecodeError):
        return _empty_state()


def save_state(state: dict, state_file: str = STATE_FILE) -> None:
    """Atomically write runtime state JSON."""
    parent = os.path.dirname(state_file)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.state-', suffix='.json', dir=parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write('\n')
        os.replace(tmp_path, state_file)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _write_text_if_changed(path: str, content: str) -> bool:
    if os.path.isfile(path):
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                if handle.read() == content:
                    return False
        except OSError:
            pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(content)
    return True


def _ensure_symlink(link_path: str, target_path: str) -> bool:
    if os.path.islink(link_path):
        if os.readlink(link_path) == target_path:
            return False
        os.unlink(link_path)
    elif os.path.exists(link_path):
        return False
    os.makedirs(os.path.dirname(link_path), exist_ok=True)
    os.symlink(target_path, link_path)
    return True


def _remove_path(path: str) -> bool:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
        return True
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
        return True
    return False


def _cleanup_empty_dir(path: str) -> None:
    try:
        if os.path.isdir(path) and not os.listdir(path):
            os.rmdir(path)
    except OSError:
        pass


def is_vyos_router_activating(runner=None) -> bool:
    """Return True if `vyos-router.service` startup is still in progress.

    Because `vyos-router.service` is `Type=simple` with `RemainAfterExit=yes`,
    systemd reports `ActiveState=active` / `SubState=running` while
    `vyos-router start` is still executing, and switches to `SubState=exited`
    only after startup completes.
    """
    run_cmd = runner or _default_runner
    rc, stdout, _ = run_cmd([
        'systemctl', 'show', 'vyos-router.service',
        '-p', 'ActiveState,SubState', '--no-pager',
    ])
    if rc != 0:
        return False
    active = ''
    sub = ''
    for line in stdout.splitlines():
        if line.startswith('ActiveState='):
            active = line.split('=', 1)[1].strip()
        elif line.startswith('SubState='):
            sub = line.split('=', 1)[1].strip()
    return active == 'activating' or (active == 'active' and sub == 'running')


def is_path_mounted(mountpoint: str = SERVICE_DISK_MOUNTPOINT) -> bool:
    """Return True if `mountpoint` is currently a mountpoint."""
    return os.path.ismount(mountpoint)


def get_mount_source(mountpoint: str = SERVICE_DISK_MOUNTPOINT, runner=None) -> str | None:
    """Return the backing source device for `mountpoint`, or None."""
    run_cmd = runner or _default_runner
    rc, stdout, _ = run_cmd(['findmnt', '-n', '-o', 'SOURCE', '--mountpoint', mountpoint])
    if rc == 0:
        src = stdout.strip()
        return src or None
    return None


def ensure_srv_skeleton(mountpoint: str = SERVICE_DISK_MOUNTPOINT) -> None:
    """Ensure standard subdirectories exist on the mounted service disk."""
    for subdir in SERVICE_DISK_SUBDIRS:
        os.makedirs(os.path.join(mountpoint, subdir), exist_ok=True)


def reconcile_mount(
    cfg: dict,
    runtime_systemd_dir: str = RUNTIME_SYSTEMD_DIR,
    mountpoint: str = SERVICE_DISK_MOUNTPOINT,
    state_file: str = STATE_FILE,
    runner=None,
    warn_fn=None,
) -> dict:
    """Generate/update `srv.mount` and mount `/srv` without blocking boot."""
    run_cmd = runner or _default_runner
    warn = warn_fn or _default_warn

    kind, val, _ = source_udev_path(cfg)
    fs_type = str(cfg.get('fs_type', 'auto'))
    options = cfg.get('options')
    container_storage = 'container_storage' in cfg
    coredump_storage = 'coredump_storage' in cfg
    source_id = f'{kind}={val}'

    state = load_state(state_file)
    state.update({
        'source': source_id,
        'fs_type': fs_type,
        'options': normalize_mount_options(options),
        'container_storage': container_storage,
        'coredump_storage': coredump_storage,
    })

    resolved = resolve_source_device(cfg, runner=run_cmd)
    if not resolved:
        warn(
            f'Service disk ({source_id}) is not present; continuing without mounting {mountpoint}.'
        )
        state['resolved_device'] = None
        state['mounted'] = False
        save_state(state, state_file)
        return {'mounted': False, 'resolved_device': None, 'source': source_id}

    state['resolved_device'] = resolved
    unit_path = os.path.join(runtime_systemd_dir, SERVICE_DISK_MOUNT_UNIT)
    unit_content = render_srv_mount_unit(resolved, fs_type=fs_type, options=options)
    unit_changed = _write_text_if_changed(unit_path, unit_content)

    current_src = get_mount_source(mountpoint, runner=run_cmd)
    already_mounted = is_path_mounted(mountpoint)

    if unit_changed:
        run_cmd(['systemctl', 'daemon-reload'])

    same_device = False
    if already_mounted and current_src:
        same_device = (
            os.path.realpath(current_src) == os.path.realpath(resolved)
        )

    if not already_mounted:
        rc, _, stderr = run_cmd(['systemctl', 'start', SERVICE_DISK_MOUNT_UNIT])
        if rc != 0:
            warn(f'Failed to start {SERVICE_DISK_MOUNT_UNIT}: {stderr.strip()}')
            state['mounted'] = False
            save_state(state, state_file)
            return {'mounted': False, 'resolved_device': resolved, 'source': source_id}
    elif not same_device or unit_changed:
        rc, _, stderr = run_cmd(['systemctl', 'restart', SERVICE_DISK_MOUNT_UNIT])
        if rc != 0:
            warn(f'Failed to restart {SERVICE_DISK_MOUNT_UNIT}: {stderr.strip()}')

    mounted = is_path_mounted(mountpoint)
    if mounted:
        ensure_srv_skeleton(mountpoint)

    state['mounted'] = mounted
    save_state(state, state_file)
    return {'mounted': mounted, 'resolved_device': resolved, 'source': source_id}


def reconcile_systemd_units(
    systemd_cfg: dict | None,
    start_now: bool = True,
    no_block: bool = False,
    systemd_dir: str = SERVICE_DISK_SYSTEMD_DIR,
    runtime_systemd_dir: str = RUNTIME_SYSTEMD_DIR,
    runtime_quadlet_dir: str = RUNTIME_QUADLET_DIR,
    lib_systemd_dir: str = LIB_SYSTEMD_DIR,
    state_file: str = STATE_FILE,
    runner=None,
    warn_fn=None,
    is_activating_fn=None,
) -> dict:
    """Link `/srv/systemd` units/quadlets/drop-ins into `/run` and reconcile state."""
    run_cmd = runner or _default_runner
    warn = warn_fn or _default_warn
    check_activating = is_activating_fn or (lambda: is_vyos_router_activating(runner=run_cmd))

    cfg = systemd_cfg or {}
    before_router = set(_as_list(cfg.get('before_router')))
    prev_state = load_state(state_file)
    prev_link_units = set(prev_state.get('link_units') or [])
    prev_link_quadlets = set(prev_state.get('link_quadlets') or [])
    prev_link_dropins = set(prev_state.get('link_dropins') or [])
    prev_dropin_files = set(prev_state.get('dropin_files') or [])
    prev_start_units = set(prev_state.get('start_units') or [])

    discovered = discover_srv_systemd_files(systemd_dir)
    selected = select_active_units(discovered, cfg)

    link_units: list[str] = []
    for unit_name in selected['link_units']:
        if os.path.exists(os.path.join(lib_systemd_dir, unit_name)):
            warn(
                f'Skipping service-disk unit "{unit_name}": conflicts with system unit in {lib_systemd_dir}.'
            )
            continue
        link_units.append(unit_name)

    link_quadlets = list(selected['link_quadlets'])
    link_dropins = list(selected['link_dropins'])
    skipped_units = set(selected['link_units']) - set(link_units)
    start_units = [u for u in selected['start_units'] if u not in skipped_units]

    # Stop units that were previously started and are no longer selected
    removed_start_units = sorted(prev_start_units - set(start_units))
    for unit_name in removed_start_units:
        run_cmd(['systemctl', 'stop', unit_name])

    # Remove stale symlinks and drop-ins
    for unit_name in sorted(prev_link_units - set(link_units)):
        _remove_path(os.path.join(runtime_systemd_dir, unit_name))

    for q_name in sorted(prev_link_quadlets - set(link_quadlets)):
        _remove_path(os.path.join(runtime_quadlet_dir, q_name))

    for rel_path in sorted(prev_link_dropins - set(link_dropins)):
        _remove_path(os.path.join(runtime_systemd_dir, rel_path))

    # Create/update current symlinks
    os.makedirs(runtime_systemd_dir, exist_ok=True)
    for unit_name in link_units:
        _ensure_symlink(
            os.path.join(runtime_systemd_dir, unit_name),
            os.path.join(systemd_dir, unit_name),
        )

    if link_quadlets:
        os.makedirs(runtime_quadlet_dir, exist_ok=True)
        for q_name in link_quadlets:
            _ensure_symlink(
                os.path.join(runtime_quadlet_dir, q_name),
                os.path.join(systemd_dir, q_name),
            )

    current_dropin_links: list[str] = []
    for dropin_dir_name in link_dropins:
        src_dir = os.path.join(systemd_dir, dropin_dir_name)
        dst_dir = os.path.join(runtime_systemd_dir, dropin_dir_name)
        os.makedirs(dst_dir, exist_ok=True)
        for conf_name in sorted(os.listdir(src_dir)):
            if not conf_name.endswith('.conf') or conf_name == DROPIN_FILENAME:
                continue
            src_conf = os.path.join(src_dir, conf_name)
            if not os.path.isfile(src_conf):
                continue
            rel = os.path.join(dropin_dir_name, conf_name)
            _ensure_symlink(os.path.join(runtime_systemd_dir, rel), src_conf)
            current_dropin_links.append(rel)

    # Remove stale user drop-in symlinks (if a file disappeared from a .d dir)
    for rel_path in sorted(prev_link_dropins - set(current_dropin_links)):
        full_rel = os.path.join(runtime_systemd_dir, rel_path)
        if os.path.islink(full_rel):
            _remove_path(full_rel)
            _cleanup_empty_dir(os.path.dirname(full_rel))

    # Write runtime 99-vyos-service-disk.conf drop-ins for concrete/instantiated units
    dropin_targets: set[str] = set()
    for unit_name in link_units:
        if not is_template_unit(unit_name):
            dropin_targets.add(unit_name)
    for unit_name in start_units:
        if not is_template_unit(unit_name):
            dropin_targets.add(unit_name)

    current_dropin_files: list[str] = []
    for unit_name in sorted(dropin_targets):
        wait_for_router = unit_name not in before_router
        rel_dropin = os.path.join(f'{unit_name}.d', DROPIN_FILENAME)
        dropin_path = os.path.join(runtime_systemd_dir, rel_dropin)
        _write_text_if_changed(dropin_path, render_unit_dropin(wait_for_router=wait_for_router))
        current_dropin_files.append(rel_dropin)

    for rel_dropin in sorted(prev_dropin_files - set(current_dropin_files)):
        dropin_path = os.path.join(runtime_systemd_dir, rel_dropin)
        _remove_path(dropin_path)
        _cleanup_empty_dir(os.path.dirname(dropin_path))

    run_cmd(['systemctl', 'daemon-reload'])

    started_units: list[str] = []
    deferred_units: list[str] = []
    if start_now and start_units:
        activating = check_activating()
        for unit_name in start_units:
            if activating and not no_block and unit_name not in before_router:
                deferred_units.append(unit_name)
                continue
            cmd = ['systemctl', 'start']
            if no_block:
                cmd.append('--no-block')
            cmd.append(unit_name)
            rc, _, stderr = run_cmd(cmd)
            if rc != 0:
                warn(f'Failed to start service-disk unit "{unit_name}": {stderr.strip()}')
            else:
                started_units.append(unit_name)

    new_state = dict(prev_state)
    new_state.update({
        'link_units': link_units,
        'link_quadlets': link_quadlets,
        'link_dropins': sorted(current_dropin_links),
        'dropin_files': sorted(current_dropin_files),
        'start_units': start_units,
        'before_router': sorted(before_router),
    })
    save_state(new_state, state_file)

    return {
        'link_units': link_units,
        'link_quadlets': link_quadlets,
        'start_units': start_units,
        'started_units': started_units,
        'deferred_units': deferred_units,
        'removed_units': removed_start_units,
    }


def teardown_service_disk(
    runtime_systemd_dir: str = RUNTIME_SYSTEMD_DIR,
    runtime_quadlet_dir: str = RUNTIME_QUADLET_DIR,
    state_file: str = STATE_FILE,
    runner=None,
) -> None:
    """Stop managed units, remove runtime symlinks/drop-ins/mount, and clear state."""
    run_cmd = runner or _default_runner
    state = load_state(state_file)

    for unit_name in sorted(state.get('start_units') or []):
        run_cmd(['systemctl', 'stop', unit_name])

    for rel_dropin in sorted(state.get('dropin_files') or []):
        path = os.path.join(runtime_systemd_dir, rel_dropin)
        _remove_path(path)
        _cleanup_empty_dir(os.path.dirname(path))

    for rel_link in sorted(state.get('link_dropins') or []):
        path = os.path.join(runtime_systemd_dir, rel_link)
        _remove_path(path)
        _cleanup_empty_dir(os.path.dirname(path))

    for unit_name in sorted(state.get('link_units') or []):
        _remove_path(os.path.join(runtime_systemd_dir, unit_name))

    for q_name in sorted(state.get('link_quadlets') or []):
        _remove_path(os.path.join(runtime_quadlet_dir, q_name))

    run_cmd(['systemctl', 'stop', COREDUMP_MOUNT_UNIT])
    _remove_path(os.path.join(runtime_systemd_dir, COREDUMP_MOUNT_UNIT))

    run_cmd(['systemctl', 'stop', SERVICE_DISK_MOUNT_UNIT])
    _remove_path(os.path.join(runtime_systemd_dir, SERVICE_DISK_MOUNT_UNIT))
    run_cmd(['systemctl', 'daemon-reload'])

    _remove_path(state_file)


def sync_coredump_storage_mount(
    use_service_disk: bool,
    runtime_systemd_dir: str = RUNTIME_SYSTEMD_DIR,
    mountpoint: str = SERVICE_DISK_MOUNTPOINT,
    source_dir: str = SERVICE_DISK_COREDUMP_DIR,
    coredump_dir: str = SYSTEMD_COREDUMP_DIR,
    runner=None,
    warn_fn=None,
) -> bool:
    """Bind-mount `/srv/coredump` onto `/var/lib/systemd/coredump` when enabled."""
    run_cmd = runner or _default_runner
    warn = warn_fn or _default_warn
    unit_path = os.path.join(runtime_systemd_dir, COREDUMP_MOUNT_UNIT)

    if use_service_disk and is_path_mounted(mountpoint):
        os.makedirs(source_dir, exist_ok=True)
        os.makedirs(coredump_dir, exist_ok=True)
        changed = _write_text_if_changed(
            unit_path,
            render_coredump_mount_unit(source_dir=source_dir, target_dir=coredump_dir),
        )
        if changed:
            run_cmd(['systemctl', 'daemon-reload'])
        if not is_path_mounted(coredump_dir):
            rc, _, stderr = run_cmd(['systemctl', 'start', COREDUMP_MOUNT_UNIT])
            if rc != 0:
                warn(f'Failed to start {COREDUMP_MOUNT_UNIT}: {stderr.strip()}')
                return False
        return is_path_mounted(coredump_dir)

    if os.path.exists(unit_path) or is_path_mounted(coredump_dir):
        run_cmd(['systemctl', 'stop', COREDUMP_MOUNT_UNIT])
        _remove_path(unit_path)
        run_cmd(['systemctl', 'daemon-reload'])
    return False


def storage_on_overlayfs(storage_path: str | None = None) -> bool:
    """Return True if the target Podman storage path resides on overlayfs."""
    import psutil

    target = storage_path or directories['podman_storage']
    path = os.path.realpath(target)
    mounts = {p.mountpoint: p.fstype for p in psutil.disk_partitions(all=True)}
    while path not in mounts and path != '/':
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return mounts.get(path) == 'overlay'


def _read_graphroot_from_storage_conf(storage_conf_path: str = STORAGE_CONF_PATH) -> str | None:
    if not os.path.isfile(storage_conf_path):
        return None
    try:
        with open(storage_conf_path, 'r', encoding='utf-8') as handle:
            for line in handle:
                match = re.match(r'\s*graphroot\s*=\s*"([^"]+)"', line)
                if match:
                    return match.group(1)
    except OSError:
        pass
    return None


def get_podman_storage_dir(
    cfg: dict | None = None,
    state_file: str = STATE_FILE,
    mountpoint: str = SERVICE_DISK_MOUNTPOINT,
) -> str:
    """Return desired Podman graphroot based on config/state and mount status."""
    use_service_disk = False
    if cfg is not None:
        use_service_disk = 'container_storage' in cfg
    else:
        state = load_state(state_file)
        use_service_disk = bool(state.get('container_storage'))

    if use_service_disk and is_path_mounted(mountpoint):
        return SERVICE_DISK_CONTAINERS_DIR
    return directories['podman_storage']


def get_active_podman_storage_dir(
    state_file: str = STATE_FILE,
    storage_conf_path: str = STORAGE_CONF_PATH,
    mountpoint: str = SERVICE_DISK_MOUNTPOINT,
) -> str:
    """Return the currently active Podman graphroot."""
    conf_root = _read_graphroot_from_storage_conf(storage_conf_path)
    if conf_root:
        return conf_root
    return get_podman_storage_dir(state_file=state_file, mountpoint=mountpoint)


def sync_container_storage_conf(
    use_service_disk: bool,
    storage_conf_path: str = STORAGE_CONF_PATH,
    mountpoint: str = SERVICE_DISK_MOUNTPOINT,
) -> str:
    """Render `/etc/containers/storage.conf` for either `/srv/containers` or default."""
    from vyos.template import render

    if use_service_disk and is_path_mounted(mountpoint):
        graphroot = SERVICE_DISK_CONTAINERS_DIR
        os.makedirs(graphroot, exist_ok=True)
    else:
        graphroot = directories['podman_storage']

    data = {'graphroot': graphroot}
    if storage_on_overlayfs(graphroot):
        data['storage_mount_program'] = podman_mount_program
    render(storage_conf_path, 'container/storage.conf.j2', data)
    return graphroot


def parse_service_disk_from_configtree(config_file: str) -> dict | None:
    """Parse `system storage service-disk` directly from a `config.boot` file."""
    if not config_file or not Path(config_file).is_file():
        return None
    from vyos.configtree import ConfigTree

    with open(config_file, 'r', encoding='utf-8') as handle:
        tree = ConfigTree(handle.read())

    base = ['system', 'storage', 'service-disk']
    if not tree.exists(base):
        return None

    cfg: dict = {}
    for key in ('uuid', 'label', 'partuuid', 'fs-type', 'options'):
        path = base + [key]
        if tree.exists(path):
            cfg[key.replace('-', '_')] = tree.return_value(path)

    if tree.exists(base + ['container-storage']):
        cfg['container_storage'] = {}

    if tree.exists(base + ['coredump-storage']):
        cfg['coredump_storage'] = {}

    systemd_base = base + ['systemd']
    if tree.exists(systemd_base):
        systemd_cfg: dict = {}
        if tree.exists(systemd_base + ['auto-load']):
            systemd_cfg['auto_load'] = {}
        for key in ('exclude', 'unit', 'before-router'):
            path = systemd_base + [key]
            if tree.exists(path):
                systemd_cfg[key.replace('-', '_')] = tree.return_values(path)
        cfg['systemd'] = systemd_cfg

    return cfg
