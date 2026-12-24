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

"""Operational-mode commands for viewing systemd coredumps."""

import json
import shutil
import subprocess
import sys
import typing

import vyos.opmode


def _run_coredumpctl(args: list[str]) -> str:
    if shutil.which('coredumpctl') is None:
        raise vyos.opmode.DataUnavailable('systemd-coredump (coredumpctl) is not installed.')

    proc = subprocess.run(
        ['coredumpctl', *args, '--no-pager'],
        capture_output=True,
        text=True,
        check=False,
    )
    stdout = (proc.stdout or '').strip()
    stderr = (proc.stderr or '').strip()
    combined = f'{stdout}\n{stderr}'.strip()
    if proc.returncode != 0:
        if 'No coredumps found' in combined:
            return 'No coredumps found.'
        raise vyos.opmode.InternalError(combined or 'coredumpctl failed.')
    return stdout or 'No coredumps found.'


def show(raw: bool):
    if raw:
        proc = subprocess.run(
            ['coredumpctl', 'list', '--json=short', '--no-pager'],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return []
        try:
            return json.loads(proc.stdout or '[]')
        except json.JSONDecodeError:
            return []
    return _run_coredumpctl(['list'])


def show_detail(raw: bool, pid: typing.Optional[str] = None):
    if raw:
        args = ['info', '--json=short']
        if pid is not None:
            args.append(str(pid))
        proc = subprocess.run(
            ['coredumpctl', *args, '--no-pager'],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return {}
        try:
            return json.loads(proc.stdout or '{}')
        except json.JSONDecodeError:
            return {}
    args = ['info']
    if pid is not None:
        args.append(str(pid))
    return _run_coredumpctl(args)


if __name__ == '__main__':
    try:
        res = vyos.opmode.run(sys.modules[__name__])
        if res:
            print(res)
    except (ValueError, vyos.opmode.Error) as e:
        print(e)
        sys.exit(1)
