# SPDX-License-Identifier: GPL-3.0-or-later
"""User-level application metadata and routing preferences; no privileged actions."""
import configparser
import json
import tempfile
import os
import pathlib
import shlex
import shutil

CURRENT = 'current'
ASK = 'ask'

def normalize_paths(value):
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(p for p in value if isinstance(p, str) and p.startswith('/') and not any(c in p for c in '\0\n\r')))

def normalize_preferences(value, paths):
    if not isinstance(value, dict):
        return {}
    result = {}
    for path in paths:
        entry = value.get(path)
        if not isinstance(entry, dict):
            continue
        mode = entry.get('mode')
        if mode == ASK:
            result[path] = {'mode': ASK}
        elif mode == 'location' and isinstance(entry.get('location'), str) and entry['location']:
            result[path] = {'mode': 'location', 'location': entry['location']}
    return result

def preference_label(entry, locations):
    mode = entry.get('mode', CURRENT)
    if mode == ASK:
        return 'Ask at launch'
    if mode == 'location':
        name = entry['location']
        return 'Preferred: ' + name + ('' if name in locations else ' (missing)')
    return 'Use current VPN'

def launch_requirements(paths, preferences, locations, active):
    """Return mismatches and whether explicit confirmation of the active location is needed."""
    errors = []
    ask = False
    for path in paths:
        entry = preferences.get(path, {})
        mode = entry.get('mode', CURRENT)
        if mode == ASK:
            ask = True
            if active not in locations:
                errors.append(f'{path}: active location is not verified yet.')
        elif mode == 'location':
            name = entry['location']
            if name not in locations:
                errors.append(f'{path}: preferred location {name} is missing. Update its preference.')
            elif name != active:
                errors.append(f'{path}: requires {name}; active location is {active or "unknown"}.')
    return errors, ask

def rename_preference(preferences, old, new):
    for entry in preferences.values():
        if entry.get('mode') == 'location' and entry.get('location') == old:
            entry['location'] = new


def desktop_catalog(roots):
    """Only simple native desktop launchers; no execution or argument expansion."""
    seen = set()
    result = {}
    for root in roots:
        for path in sorted(pathlib.Path(root).glob('*.desktop')):
            if path.name in seen:
                continue
            seen.add(path.name)
            try:
                c = configparser.ConfigParser(interpolation=None, strict=False)
                c.read(path, encoding='utf-8')
                d = c['Desktop Entry']
                if d.get('Type') != 'Application' or any(d.getboolean(k, fallback=False) for k in ('Hidden', 'NoDisplay', 'Terminal', 'DBusActivatable')):
                    continue
                args = [a for a in shlex.split(d.get('Exec', '')) if a not in ('%f', '%F', '%u', '%U', '%i', '%c', '%k')]
                if len(args) != 1 or '%' in args[0]:
                    continue
                exe = shutil.which(args[0])
                if not exe or not os.path.isabs(exe) or pathlib.Path(exe).name in ('flatpak', 'env', 'sh', 'bash', 'pkexec', 'sudo', 'xdg-open'):
                    continue
                result.setdefault(exe, (d.get('Name', path.stem), d.get('Icon', '')))
            except (OSError, ValueError, KeyError, configparser.Error):
                continue
    return result

KNOWN = {'discord': ('Discord', 'discord'), 'steam': ('Steam', 'steam'), 'firefox': ('Firefox', 'firefox'), 'chromium-browser': ('Chromium', 'chromium-browser'), 'chromium': ('Chromium', 'chromium'), 'deluge-gtk': ('Deluge', 'deluge'), 'dofus': ('Dofus', 'dofus')}

def metadata(path, catalog):
    if path in catalog:
        return catalog[path]
    base = pathlib.Path(path).name
    return KNOWN.get(base.casefold(), (base or path, 'application-x-executable'))


def save_preferences(path, data):
    """Replace a private preferences file atomically, retaining old data on failure."""
    path = pathlib.Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.manager-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, indent=2)
            stream.write('\n')
            os.fchmod(stream.fileno(), 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
