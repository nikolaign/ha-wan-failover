#!/usr/bin/env python3
"""HAOS two-gateway watchdog. Run in host-network SSH app as root."""
import argparse
import json
import ipaddress
import os
import fcntl
import http.client
import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import time

BASE = Path(__file__).resolve().parent
SIMULATE = BASE / 'simulate_primary_down'
JOURNAL = BASE / 'routes-owned.json'
TABLE = '42429'
MARK = 0x40000000
PREF = '5100'
METRIC = '50'
PROTO = '99'
RULE_ARGS = ('pref', PREF, 'fwmark', hex(MARK) + '/0xffffffff', 'table', TABLE)
STOP = False
TLS = ssl.create_default_context()
log = logging.getLogger('wan')


def configure():
    global DEV, PRIMARY, BACKUP, INTERVAL, FAILURES, RECOVERY, V4, V6, OWNER
    cfg = json.loads((BASE / 'config.json').read_text())
    DEV = cfg['interface']
    if not isinstance(DEV, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', DEV):
        raise ValueError('Invalid interface name')
    PRIMARY = str(ipaddress.IPv4Address(cfg['primary_gateway']))
    BACKUP = str(ipaddress.IPv4Address(cfg['backup_gateway']))
    if PRIMARY == BACKUP:
        raise ValueError('Gateways must be different')
    def positive(key, default, minimum):
        value = cfg.get(key, default)
        if type(value) is not int or value < minimum:
            raise ValueError(f'{key} must be an integer >= {minimum}')
        return value
    INTERVAL = positive('check_interval_seconds', 15, 10)
    FAILURES = positive('failure_count', 3, 1)
    RECOVERY = positive('recovery_seconds', 60, 0)
    V4 = ('default', 'via', BACKUP, 'dev', DEV, 'metric', METRIC, 'proto', PROTO)
    V6 = ('unreachable', 'default', 'metric', METRIC, 'proto', PROTO)
    OWNER = {'version': 1, 'interface': DEV, 'primary': PRIMARY, 'backup': BACKUP}


def ip(*args, check=True):
    return subprocess.run(['ip', *args], check=check, capture_output=True,
                          text=True, timeout=5)


def stop(*_):
    global STOP
    STOP = True


def probe(gateway):
    ip('-4', 'route', 'replace', 'table', TABLE, 'default', 'via', gateway,
       'dev', DEV, 'onlink')
    # Independent public HTTPS endpoints, no DNS dependency.
    for addr, host, path in [('1.1.1.1', '1.1.1.1', '/cdn-cgi/trace'),
                             ('8.8.8.8', 'dns.google', '/resolve?name=example.com&type=A')]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(4)
                raw.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_MARK', 36), MARK)
                raw.connect((addr, 443))
                with TLS.wrap_socket(raw, server_hostname=host) as tls:
                    tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
                    resp = http.client.HTTPResponse(tls)
                    resp.begin()
                    if resp.status == 200:
                        return True
        except (OSError, http.client.HTTPException):
            pass
    return False


def route_lines(family):
    return ip(family, 'route', 'show', 'default', 'proto', PROTO).stdout.splitlines()


def own_line(family, line):
    # iproute2 may display protocol 99 by its symbolic name, openr.
    if family == '-4':
        return bool(re.fullmatch(rf'default via {re.escape(BACKUP)} dev {re.escape(DEV)}(?: proto (?:99|openr))? metric 50', line.strip()))
    return bool(re.fullmatch(r'unreachable default(?: dev lo)?(?: proto (?:99|openr))? metric 50(?: pref medium)?', line.strip()))


def owned(family):
    lines = route_lines(family)
    if any(not own_line(family, line) for line in lines):
        raise RuntimeError('Unexpected proto 99 default route: ' + repr(lines))
    return bool(lines)


def restore():
    for family, route in [('-4', V4), ('-6', V6)]:
        if owned(family):
            ip(family, 'route', 'del', *route)
        if owned(family):
            raise RuntimeError('Could not remove own failover route')


def probe_objects():
    rules = ip('-4', 'rule', 'show').stdout.splitlines()
    relevant = [line for line in rules if line.startswith(PREF + ':') or 'lookup ' + TABLE in line or 'fwmark 0x40000000' in line]
    table = ip('-4', 'route', 'show', 'table', TABLE, check=False).stdout.splitlines()
    return relevant, table


def clean_journal():
    # Validate all objects before deleting any. Only our reserved objects are allowed.
    rules, table = probe_objects()
    if len(rules) > 1 or any(not re.fullmatch(r'5100:\s+from all fwmark 0x40000000(?:/0xffffffff)? lookup 42429', line.strip()) for line in rules):
        raise RuntimeError('Unexpected probe rule: ' + repr(rules))
    if len(table) > 1 or any(not re.fullmatch(rf'default via (?:{re.escape(PRIMARY)}|{re.escape(BACKUP)}) dev {re.escape(DEV)}(?: proto boot)? onlink', line.strip()) for line in table):
        raise RuntimeError('Unexpected probe table: ' + repr(table))
    for family in ('-4', '-6'):
        owned(family)
    restore()
    if rules:
        ip('-4', 'rule', 'del', *RULE_ARGS)
    if table:
        ip('-4', 'route', 'flush', 'table', TABLE)
    if any(probe_objects()):
        raise RuntimeError('Probe cleanup incomplete')
    JOURNAL.unlink(missing_ok=True)


def activate():
    # Never replace another route at the reserved metric.
    for family, route in [('-4', V4), ('-6', V6)]:
        current = ip(family, 'route', 'show', 'default').stdout
        own = owned(family)
        if not own:
            if any(re.search(r'\bmetric 50\b', line) for line in current.splitlines()):
                raise RuntimeError(f'{family} metric 50 already used')
            ip(family, 'route', 'add', *route)
    if not re.search(rf'\bvia {re.escape(BACKUP)} dev {re.escape(DEV)}(?:\s|$)',
                     ip('-4', 'route', 'get', '9.9.9.9').stdout):
        raise RuntimeError('Backup route is not selected')
    # Global IPv6 should fail fast, while more-specific LAN/Tailscale routes remain.
    if ip('-6', 'route', 'get', '2606:4700:4700::1111', check=False).returncode == 0:
        raise RuntimeError('Public IPv6 still has a usable route')


def write_status(p, b, active):
    try:
        parent = Path(f'/proc/{os.getppid()}/cmdline').read_bytes()
        runner_ok = any(arg.startswith(b'/') and Path(os.fsdecode(arg)).resolve() == BASE / 'runner.sh'
                        for arg in parent.split(b'\0'))
    except OSError:
        runner_ok = False
    data = {'health': 'healthy' if runner_ok else 'runner_missing',
            'fiber': 'online' if p else 'offline',
            'lte': 'online' if b else 'offline',
            'active': 'LTE' if active else 'fiber',
            'primary_gateway': PRIMARY, 'backup_gateway': BACKUP}
    tmp = BASE / 'status.json.tmp'
    tmp.write_text(json.dumps(data) + '\n')
    tmp.replace(BASE / 'status.json')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--auto', action='store_true', help='Allow default route changes')
    mode.add_argument('--cleanup', action='store_true', help='Recover journaled routes and exit')
    args = parser.parse_args()
    configure()
    lock = open(BASE / 'watchdog.lock', 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('Watchdog is already running')
    # Journal is written before route creation while the process holds the lock.
    # It remains after SIGKILL and authorizes cleanup on the next start.
    if JOURNAL.exists():
        if json.loads(JOURNAL.read_text()) != OWNER:
            raise RuntimeError('Unknown ownership journal; inspect manually')
        log.warning('Recovering routes left by previous instance')
        clean_journal()
    if args.cleanup:
        (BASE / 'status.json').unlink(missing_ok=True)
        log.info('Cleanup complete; verify default routes')
        return
    rules, table = probe_objects()
    if rules or table:
        raise SystemExit('Probe table/rule already in use; inspect before starting')
    for family in ('-4', '-6'):
        if owned(family):
            raise SystemExit('Existing proto 99 default route; inspect before starting')
    if args.auto and any(re.search(r'\bmetric 50\b', ip(family, 'route', 'show', 'default').stdout) for family in ('-4', '-6')):
        raise SystemExit('Metric 50 already in use')
    with JOURNAL.open('x') as journal:
        journal.write(json.dumps(OWNER) + '\n')
        journal.flush()
        os.fsync(journal.fileno())
    active = False
    failures = 0
    recovered = None
    previous = None
    last_heartbeat = float("-inf")
    last_report = None
    try:
        ip('-4', 'route', 'add', 'table', TABLE, 'default', 'via', PRIMARY, 'dev', DEV, 'onlink')
        ip('-4', 'rule', 'add', 'pref', PREF, 'fwmark', hex(MARK) + '/0xffffffff', 'table', TABLE)
        log.info('Started mode=%s', 'auto' if args.auto else 'monitor')
        while not STOP:
            started = time.monotonic()
            p = probe(PRIMARY) and not SIMULATE.exists()
            b = probe(BACKUP)
            now = time.monotonic()
            failures = 0 if p else failures + 1
            recovered = (recovered if recovered is not None else now) if p else None
            status = (p, b, active)
            if status != previous:
                log.info('fiber=%s lte=%s active=%s%s', p, b, 'LTE' if active else 'fiber', ' (simulated fiber loss)' if SIMULATE.exists() else '')
                previous = status
            if args.auto and not STOP:
                if not active and not p and failures >= FAILURES and b:
                    activate()
                    active = True
                    log.info('FAILOVER -> LTE')
                elif active and p and (not b or now - recovered >= RECOVERY):
                    restore()
                    active = False
                    log.info('FAILBACK -> fiber')
                elif active:
                    # Restore our route if a DHCP refresh removed it.
                    activate()
            report = (p, b, active)
            if args.auto and (report != last_report or now - last_heartbeat >= 30):
                try:
                    write_status(p, b, active)
                except OSError:
                    log.warning('Could not write status heartbeat', exc_info=True)
                last_heartbeat = now
                last_report = report
            while not STOP and time.monotonic() - started < INTERVAL:
                time.sleep(0.5)
    finally:
        if args.auto:
            try:
                (BASE / "status.json").unlink(missing_ok=True)
            except OSError:
                log.warning("Could not remove status heartbeat", exc_info=True)
        clean_journal()
        log.info('Stopped; temporary routes removed (verify on host)')


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.setLevel(logging.INFO)
    fmt = logging.Formatter('%(asctime)s %(levelname)s %(message)s')
    for handler in (logging.StreamHandler(), RotatingFileHandler(BASE / 'watchdog.log', maxBytes=128 * 1024, backupCount=1)):
        handler.setFormatter(fmt)
        log.addHandler(handler)
    try:
        main()
    except Exception:
        log.exception('Watchdog failed')
        raise SystemExit(1)
