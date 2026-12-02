#!/usr/bin/env python3
"""Add advisory APS SessionStart guidance, preserving unrelated native settings.

Existing configuration is backed up privately before an atomic replacement.
This never changes permissions, enables disabled hooks, or bypasses Codex trust.
Configuration read-back is NOT proof a native runtime has executed the hook.
"""
from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import uuid

PROVIDERS = {'codex': ('.codex', 'hooks.json'), 'claude': ('.claude', 'settings.json'),
             'gemini': ('.gemini', 'settings.json')}
ANTIGRAVITY_PLUGIN_REL = ('.gemini', 'config', 'plugins', 'aps-jualm-lifecycle')
MODULE = 'agent_pooper_scooper.agent_hook'
MAX_CONFIG = 512 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

# Keep installer and public registry on the same versioned event table.
try:
    from agent_pooper_scooper.provider_registry import (
        PROVIDER_JUALM_EVENTS, VERSIONED_EVENT_PROFILES, event_profile, capability_preview,
    )
except ModuleNotFoundError as exc:
    if exc.name != "agent_pooper_scooper":
        raise
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from agent_pooper_scooper.provider_registry import (
        PROVIDER_JUALM_EVENTS, VERSIONED_EVENT_PROFILES, event_profile, capability_preview,
    )


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate settings keys')
        result[key] = value
    return result


def _parse(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                      parse_constant=lambda _x: (_ for _ in ()).throw(ValueError('invalid number')))


def merged_settings(value, provider, python):
    if provider not in PROVIDERS or type(value) is not dict:
        raise ValueError('supported provider and settings object required')
    if not os.path.isabs(python) or '\n' in python or '\0' in python:
        raise ValueError('absolute interpreter required')
    value = copy.deepcopy(value)
    hooks = value.setdefault('hooks', {})
    if type(hooks) is not dict:
        raise ValueError('invalid hooks configuration')
    sessions = hooks.setdefault('SessionStart', [])
    if type(sessions) is not list:
        raise ValueError('invalid session hooks')
    sources = 'startup|resume|clear' if provider == 'gemini' else 'startup|resume|clear|compact|fork'
    definition = {'matcher': '^(' + sources + ')$', 'hooks': [{
        'type': 'command', 'command': shlex.join([python, '-I', '-B', '-m', MODULE, '--provider', provider]),
        'timeout': 5000 if provider == 'gemini' else 5}]}
    if provider == 'gemini':
        definition.pop('matcher')  # Lifecycle matching is exact, not regex.
    if definition in sessions:
        return value
    for group in sessions:
        if type(group) is not dict or type(group.get('hooks')) is not list:
            raise ValueError('invalid existing session hook')
        for handler in group['hooks']:
            if type(handler) is not dict:
                raise ValueError('invalid existing hook handler')
            if MODULE in str(handler.get('command', '')):
                raise ValueError('different APS hook already configured; review before replacement')
    sessions.append(definition)
    return value


def merged_jualm_settings(value, provider, python, state_dir, provider_version=None):
    if provider not in PROVIDERS or type(value) is not dict:
        raise ValueError('supported provider and settings object required')
    if not os.path.isabs(python) or '\n' in python or '\0' in python:
        raise ValueError('absolute interpreter required')
    if not isinstance(state_dir, str) or not os.path.isabs(state_dir) or '\n' in state_dir or '\0' in state_dir:
        raise ValueError('absolute JUALM state directory required')
    value = copy.deepcopy(value)
    hooks = value.setdefault('hooks', {})
    if type(hooks) is not dict:
        raise ValueError('invalid hooks configuration')

    cmd = shlex.join([python, '-I', '-B', '-m', MODULE, '--provider', provider, '--state-dir', state_dir])
    timeout_val = 5000 if provider == 'gemini' else 5

    for event_name in event_profile(provider, provider_version)['supported']:
        groups = hooks.setdefault(event_name, [])
        if type(groups) is not list:
            raise ValueError('invalid hook event group')
        cleaned = []
        for grp in groups:
            if type(grp) is not dict or type(grp.get('hooks')) is not list:
                raise ValueError('invalid existing hook entry')
            kept_handlers = [
                h for h in grp['hooks']
                if type(h) is dict and MODULE not in str(h.get('command', ''))
            ]
            if len(kept_handlers) != len([h for h in grp['hooks'] if type(h) is dict]):
                if kept_handlers:
                    new_grp = copy.deepcopy(grp)
                    new_grp['hooks'] = kept_handlers
                    cleaned.append(new_grp)
            else:
                if any(type(h) is not dict for h in grp['hooks']):
                    raise ValueError('invalid existing hook handler')
                cleaned.append(grp)
        handler = {'type': 'command', 'command': cmd, 'timeout': 3 if provider == 'codex' and event_name in ('SessionEnd', 'Interrupt') else timeout_val}
        if provider == 'gemini':
            handler['name'] = 'aps-jualm-lifecycle'
        entry = {'hooks': [handler]}
        if event_name == 'SessionStart' and provider != 'gemini':
            entry['matcher'] = '^(startup|resume|clear|compact|fork)$'
        elif event_name == 'AfterTool' and provider == 'gemini':
            entry['matcher'] = '*'
        cleaned.append(entry)
        hooks[event_name] = cleaned
    return value


def _open_directory(path):
    path = Path(path)
    if not path.is_absolute() or os.fspath(path) != os.path.normpath(path):
        raise ValueError('absolute normalized physical directory required')
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd); fd = nxt
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
            raise ValueError('owner-controlled directory required')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(parent, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o022 or info.st_size > MAX_CONFIG):
            raise ValueError('bounded owner-controlled regular settings required')
        raw = stream.read(MAX_CONFIG + 1)
        if len(raw) > MAX_CONFIG:
            raise ValueError('settings limit exceeded')
    return raw, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _new_file(parent, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=parent)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    os.fsync(parent)


def _backups(home):
    parent = _open_directory(home)
    try:
        for name in ('.local', 'share', 'agent-pooper-scooper', 'hook-backups'):
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
            nxt = os.open(name, DIR_FLAGS, dir_fd=parent)
            info = os.fstat(nxt)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(nxt)
                raise ValueError('unsafe private backup parent')
            os.close(parent); parent = nxt
        if stat.S_IMODE(os.fstat(parent).st_mode) != 0o700:
            raise ValueError('private backup directory required')
        return parent
    except BaseException:
        os.close(parent)
        raise


def _install_antigravity_plugin(home, python, state_dir, dry_run=False):
    if not isinstance(state_dir, str) or not os.path.isabs(state_dir) or '\n' in state_dir or '\0' in state_dir:
        raise ValueError('absolute JUALM state directory required for antigravity plugin')
    state_dir = os.path.abspath(state_dir)
    base_cmd = [python, '-I', '-B', '-m', MODULE, '--provider', 'antigravity', '--state-dir', state_dir]

    def hcmd(ev):
        return shlex.join(base_cmd + ['--event', ev])

    plugin_manifest = {
        'name': 'aps-jualm-lifecycle',
        'displayName': 'APS JUALM Lifecycle & Real-Time GC Receipts',
        'version': '0.4.0',
        'description': 'Non-blocking JUALM 2.0 scratch allocation, provenance capture, async in-flight collection, and inline real-time GC receipt injection for Antigravity.',
    }
    hooks_doc = {
        'aps-jualm-lifecycle': {
            'SessionStart': [{'type': 'command', 'command': hcmd('SessionStart'), 'timeout': 5}],
            'PreInvocation': [{'type': 'command', 'command': hcmd('PreInvocation'), 'timeout': 5}],
            'PostToolUse': [
                {
                    'matcher': '*',
                    'hooks': [{'type': 'command', 'command': hcmd('PostToolUse'), 'timeout': 5}],
                }
            ],
            'PostInvocation': [{'type': 'command', 'command': hcmd('PostInvocation'), 'timeout': 5}],
            'Stop': [{'type': 'command', 'command': hcmd('Stop'), 'timeout': 5}],
        }
    }
    raw_plugin = (json.dumps(plugin_manifest, indent=2, ensure_ascii=True) + '\n').encode('utf-8')
    raw_hooks = (json.dumps(hooks_doc, indent=2, ensure_ascii=True) + '\n').encode('utf-8')

    result = {
        'provider': 'antigravity',
        'status': 'planned' if dry_run else 'configured',
        'runtime_verified': False,
        'trust_review_required': False,
        'backup_name': None,
        'supported_hooks': list(PROVIDER_JUALM_EVENTS['antigravity']['supported']),
        'wrapper_required_events': list(PROVIDER_JUALM_EVENTS['antigravity']['wrapper_required']),
    }
    if dry_run:
        return result

    cur = _open_directory(home / '.gemini')
    bdir = lock = None
    try:
        for seg in ('config', 'plugins', 'aps-jualm-lifecycle'):
            try:
                os.mkdir(seg, 0o755, dir_fd=cur)
                os.fsync(cur)
            except FileExistsError:
                pass
            nxt = os.open(seg, DIR_FLAGS, dir_fd=cur)
            info = os.fstat(nxt)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
                os.close(nxt)
                raise ValueError('unsafe antigravity plugin directory')
            os.close(cur)
            cur = nxt
        bdir = _backups(home)
        lock = os.open('antigravity.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=bdir)
        li = os.fstat(lock)
        if (not stat.S_ISREG(li.st_mode) or li.st_nlink != 1 or li.st_uid != os.getuid()
                or stat.S_IMODE(li.st_mode) != 0o600):
            raise ValueError('unsafe installer lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before_hooks, hooks_id = _read(cur, 'hooks.json')
        before_plug, plug_id = _read(cur, 'plugin.json')
        if before_hooks == raw_hooks and before_plug == raw_plugin:
            result['status'] = 'unchanged'
            result['configuration_sha256'] = hashlib.sha256(raw_hooks).hexdigest()
            return result
        if before_hooks is not None:
            bname = 'antigravity-' + uuid.uuid4().hex + '.json'
            _new_file(bdir, bname, before_hooks)
            result['backup_name'] = bname
        stage_plug = '.aps-ag-plug-' + uuid.uuid4().hex + '.json'
        stage_hooks = '.aps-ag-hooks-' + uuid.uuid4().hex + '.json'
        _new_file(cur, stage_plug, raw_plugin)
        os.chmod(stage_plug, 0o644, dir_fd=cur, follow_symlinks=False)
        _new_file(cur, stage_hooks, raw_hooks)
        os.chmod(stage_hooks, 0o644, dir_fd=cur, follow_symlinks=False)
        if _read(cur, 'hooks.json') != (before_hooks, hooks_id) or _read(cur, 'plugin.json') != (before_plug, plug_id):
            raise ValueError('antigravity plugin changed concurrently; staged evidence retained')
        os.replace(stage_plug, 'plugin.json', src_dir_fd=cur, dst_dir_fd=cur)
        os.replace(stage_hooks, 'hooks.json', src_dir_fd=cur, dst_dir_fd=cur)
        os.fsync(cur)
        cur_hooks, _ = _read(cur, 'hooks.json')
        cur_plug, _ = _read(cur, 'plugin.json')
        if cur_hooks != raw_hooks or cur_plug != raw_plugin:
            raise ValueError('antigravity plugin read-back mismatch')
        result['configuration_sha256'] = hashlib.sha256(cur_hooks).hexdigest()
        return result
    finally:
        for fd in (lock, bdir, cur):
            if fd is not None:
                os.close(fd)


def install(home, provider, python, dry_run=False, *, state_dir=None, provider_version=None):
    if (provider not in PROVIDERS and provider != 'antigravity') or type(dry_run) is not bool:
        raise ValueError('supported provider required')
    home = Path(home)
    # Keep the venv path intact: resolving a Python symlink could lose its venv.
    python = os.path.abspath(python)
    if not os.path.isfile(python) or not os.access(python, os.X_OK):
        raise ValueError('existing executable Python required')
    if provider == 'antigravity':
        return _install_antigravity_plugin(home, python, state_dir, dry_run=dry_run)
    directory, filename = PROVIDERS[provider]
    parent = _open_directory(home / directory)
    backup = lock = None
    try:
        before, identity = _read(parent, filename)
        value = {} if before is None else _parse(before)
        if state_dir is not None:
            proposed = merged_jualm_settings(value, provider, python, os.path.abspath(state_dir), provider_version)
        else:
            proposed = merged_settings(value, provider, python)
        result = {'provider': provider, 'status': 'planned' if dry_run else 'configured',
                  'runtime_verified': False, 'trust_review_required': provider == 'codex',
                  'backup_name': None}
        if state_dir is not None:
            result.update(capability_preview(provider, provider_version))
        if proposed == value:
            result['status'] = 'unchanged'
            return result
        after = (json.dumps(proposed, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()
        if len(after) > MAX_CONFIG:
            raise ValueError('settings limit exceeded')
        if dry_run:
            return result
        backup = _backups(home)
        lock = os.open(provider + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=backup)
        li = os.fstat(lock)
        if (not stat.S_ISREG(li.st_mode) or li.st_nlink != 1 or li.st_uid != os.getuid()
                or stat.S_IMODE(li.st_mode) != 0o600):
            raise ValueError('unsafe installer lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if _read(parent, filename) != (before, identity):
            raise ValueError('settings changed concurrently; nothing replaced')
        if before is not None:
            name = provider + '-' + uuid.uuid4().hex + '.json'
            _new_file(backup, name, before)
            result['backup_name'] = name
        stage = '.aps-hooks-' + uuid.uuid4().hex + '.json'
        _new_file(parent, stage, after)
        if _read(parent, filename) != (before, identity):
            raise ValueError('settings changed concurrently; staged evidence retained')
        if before is None:
            os.link(stage, filename, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            os.unlink(stage, dir_fd=parent)
        else:
            os.replace(stage, filename, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        current, _ = _read(parent, filename)
        if current != after:
            raise ValueError('configuration read-back mismatch')
        result['configuration_sha256'] = hashlib.sha256(current).hexdigest()
        return result
    finally:
        for fd in (lock, backup, parent):
            if fd is not None:
                os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--provider', choices=tuple(PROVIDERS) + ('antigravity',), required=True)
    parser.add_argument('--python', required=True)
    parser.add_argument('--home', default=os.fspath(Path.home()))
    parser.add_argument('--state-dir', help='JUALM broker state dir to configure full JUALM lifecycle hooks')
    parser.add_argument('--provider-version', help='Exact locally observed provider version; candidate configuration only')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    try:
        result = install(args.home, args.provider, args.python, args.dry_run, state_dir=args.state_dir, provider_version=args.provider_version)
    except Exception:
        print('APS hook configuration refused; inspect settings and private backups. No permission or trust override was applied.', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
