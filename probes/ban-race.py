#!/usr/bin/env python3
"""Runs INSIDE a disposable container of the product image (see ban-race-inner.sh). Proofs for the overlapping action-start race.

usage: ban-race.py LABEL SETUPDIR [scenario ...]    (no scenario = all)

LABEL names the revision under test in the output, SETUPDIR holds its ovpn-ban.sh. Every scenario starts from the same state: the chain
OVPN_BAN with its UDP/1194 jump, ten permanent bans (ten DROP rules, ten rows). The firewall is the real nft backend of the container.
Scenarios:
  race-plain   A (port 1196) is paused after its first real jump insert; B (port 1195) is started; A is released. On the old order B finishes
               while A is paused (B removes A's jump as stale) and A then removes B's jump: no jump at all. exit 0 variant.
  race-refuse  the same, and every LATER insert of the UDP/1196 jump is refused: the zero-jump state is final and A exits 1.
  v6-race      race-plain with IPv6 on and required (real ip6tables): both families end with a jump.
  race-late    A is stopped (SIGSTOP) right after it is spawned, before the lock and before any firewall call; B completes; A is resumed.
  deny         B (1195) completes, then A (1196) runs with every insert of its jump refused: B's working jump must survive, A exits non-zero.
  vanish-s     an outside actor removes A's new jump just before the listing the stale deletion reads; later inserts are refused.
  vanish-c     the same, just before the re-check of the jump (a start that makes one).
  create insert scope partial : the four single-start injections of the review (the start must exit 1, remove nothing, leave the state as it was).
  steady       three starts of the SAME scope at once: the jump and the ten rules never leave.
  stress       rounds of two starts and of three starts at the same time (RACE_STRESS="30,10" by default), no shim; zero-jump listings are counted.
Exit status = the number of failed verdicts.
"""
import hashlib
import os
import re
import shutil
import signal
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

label, setupdir = sys.argv[1], sys.argv[2]
wanted = sys.argv[3:]
root = Path('/fixture')
state_dir = root / 'state'
state = state_dir / 'bans.tsv'
history = state_dir / 'bans-history.tsv'
tool = f'{setupdir}/ovpn-ban.sh'
ips = [f'192.0.2.{i}' for i in range(11, 21)]
calls = root / 'fw.calls'
base_env = {
    **os.environ,
    'OVPN_BAN_PORT': '1194', 'OVPN_BAN_PROTOS': 'udp', 'OVPN_BAN_IPV6': 'false', 'OVPN_BAN_IPV6_REQUIRED': 'false',
    'OVPN_BAN_STATE': str(state), 'OVPN_BAN_HISTORY': str(history), 'OVPN_BAN_LEGACY_DIR': str(root / 'nonexistent'),
    'OVPN_AUDIT_LOG': str(root / 'nonexistent.tsv'), 'OVPN_BAN_LOG': str(root / 'openvpn.log'),
    'OVPN_BAN_EVENTS_LOG': str(state_dir / 'ban-events.log'), 'OVPN_TELEGRAM_ENABLED': 'false', 'OVPN_BAN_IGNOREIP': '127.0.0.1/8',
}
fails = 0


def say(s=''):
    print(s, flush=True)


def verdict(text, ok):
    global fails
    say(f'VERDICT {"PASS" if ok else "FAIL"}: {text}')
    if not ok:
        fails += 1


def fw():
    return sp.run(['iptables', '-w', '5', '-S'], capture_output=True, text=True, check=True).stdout


def jumps(text):
    return [l for l in text.splitlines() if l.startswith('-A INPUT ') and l.endswith(' -j OVPN_BAN')]


def drops(text):
    return [l for l in text.splitlines() if l.startswith('-A OVPN_BAN ') and l.endswith(' -j DROP')]


def want_rows():
    return 12 if base_env['OVPN_BAN_IPV6'] == 'true' else 10


def rows():
    try:
        return len([l for l in state.read_text().splitlines() if l.strip()])
    except OSError:
        return -1


def fingerprint(p):
    s = p.stat()
    return (s.st_ino, s.st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())


def start_bg(port='1194', protos='udp', env_extra=None):
    env = {**base_env, 'OVPN_BAN_PORT': port, 'OVPN_BAN_PROTOS': protos, **(env_extra or {})}
    return sp.Popen(['bash', tool, 'action-start'], env=env, text=True, stdout=sp.PIPE, stderr=sp.PIPE)


def start(port='1194', protos='udp', env_extra=None):
    p = start_bg(port, protos, env_extra)
    out, err = p.communicate(timeout=60)
    return p.returncode, err.strip()


def ban(*args):
    p = sp.run(['bash', tool, *args], env=base_env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, (args, p.returncode, p.stderr)


def fresh():
    """Empty namespace; chain with the UDP/1194 jump; ten permanent bans."""
    sp.run(['iptables', '-w', '5', '-F'], check=True)
    sp.run(['iptables', '-w', '5', '-X'], check=True)
    sp.run(['ip6tables', '-w', '5', '-F'], check=True)
    sp.run(['ip6tables', '-w', '5', '-X'], check=True)
    shutil.rmtree(state_dir, ignore_errors=True)
    for x in root.iterdir():
        if x.is_file():
            x.unlink()
    state_dir.mkdir(mode=0o700)
    ban('init')
    ban('setup')
    for ip in ips:
        ban('ban-manual', ip, 'race-fixture')
    if base_env['OVPN_BAN_IPV6'] == 'true':
        for ip in ('2001:db8:1::11', '2001:db8:2::12'):
            ban('ban-manual', ip, 'race-fixture')
    calls.write_text('')
    t = fw()
    assert len(jumps(t)) == 1 and len(drops(t)) == 10 and rows() == want_rows(), t


class Sampler(threading.Thread):
    """Complete 'iptables -S' listings (one call = one atomic read on nft); counts the listings without any jump to OVPN_BAN."""

    def __init__(self):
        super().__init__(daemon=True)
        self.halt = threading.Event()
        self.n = self.nojump = self.fewer = 0

    def run(self):
        while not self.halt.is_set():
            t = fw()
            self.n += 1
            if not jumps(t):
                self.nojump += 1
            if len(drops(t)) < 10:
                self.fewer += 1

    def finish(self):
        self.halt.set()
        self.join()
        return self.n, self.nojump, self.fewer


def show(title, text=None):
    text = fw() if text is None else text
    say(f'--- iptables -S {title}')
    say(text.rstrip())
    say(f'    => INPUT jumps to OVPN_BAN: {len(jumps(text))}, DROP rules in OVPN_BAN: {len(drops(text))}, ban rows: {rows()}')


def changes():
    return [l for l in calls.read_text().splitlines() if l.startswith(('-w 5 -I INPUT', '-w 5 -D INPUT', 'REFUSED ', 'VANISHED'))]


def final_checks(name, text, a_rc=None, a_rc_nonzero=None):
    j, d, r = len(jumps(text)), len(drops(text)), rows()
    verdict(f'{name}: the end state has a live jump ({j}), ten DROP rules ({d}) and {want_rows()} rows ({r})', j >= 1 and d == 10 and r == want_rows())
    if a_rc_nonzero is not None:
        verdict(f'{name}: A exited {a_rc}, expected {"non-zero" if a_rc_nonzero else "0"}', (a_rc != 0) == a_rc_nonzero)


def race(mode):
    say()
    say(f'=== {mode} [{label}]: A = action-start for udp/1196 (paused after its first real insert), B = action-start for udp/1195')
    fresh()
    show('baseline (the UDP/1194 jump, ten rules, ten rows)')
    samp = Sampler()
    samp.start()
    a = start_bg('1196', 'udp', {'OVPN_IPTABLES_BIN': 'race-iptables', 'RACE_MODE': {'race-plain': 'pause', 'race-refuse': 'refuse'}[mode]})
    for _ in range(200):
        if (root / 'first-insert').exists():
            break
        assert a.poll() is None, a.communicate()
        time.sleep(.05)
    else:
        raise AssertionError('first real insert of A not observed')
    show('A is paused after its UDP/1196 insert')
    b = start_bg('1195', 'udp')
    t0 = time.monotonic()
    while b.poll() is None and time.monotonic() - t0 < 3:
        time.sleep(.05)
    if b.poll() is None:
        say('B is still running after 3 s: it is WAITING for the state lock that A holds')
    else:
        say(f'B completed (exit {b.returncode}) while A is paused (A holds no state lock yet)')
    show('with A still paused, after B')
    (root / 'release').touch()
    _, a_err = a.communicate(timeout=60)
    _, b_err = b.communicate(timeout=60)
    n, nojump, fewer = samp.finish()
    after_del = root / 'race-after-delete.rules'
    if after_del.exists():
        show("right after A's delete of B's UDP/1195 jump (snapshot taken by the shim in the same call)", after_del.read_text())
    final = fw()
    show('FINAL')
    say(f'A exit {a.returncode}: {" | ".join(a_err.splitlines()[-3:])}')
    say(f'B exit {b.returncode}: {" | ".join(b_err.splitlines()[-3:])}')
    say('firewall calls that changed INPUT, in order:')
    say('\n'.join('    ' + l for l in changes()))
    say(f'sampler: {n} complete listings during the scenario, {nojump} with NO jump, {fewer} with fewer than 10 DROP rules')
    final_checks(mode, final, a.returncode, False if mode == 'race-plain' else None)
    verdict(f'{mode}: no sampled listing, and not the shim snapshot after the delete, had zero jumps',
            nojump == 0 and (not after_del.exists() or len(jumps(after_del.read_text())) >= 1))


def fw6():
    return sp.run(['ip6tables', '-w', '5', '-S'], capture_output=True, text=True, check=True).stdout


def v6race():
    say()
    say(f'=== v6-race [{label}]: IPv6 on and required (real ip6tables nft): the race-plain sequence with a v4 and a v6 jump per start and two v6 bans')
    base_env.update(OVPN_BAN_IPV6='true', OVPN_BAN_IPV6_REQUIRED='true')
    try:
        race('race-plain')
        f6 = fw6()
        say('--- ip6tables -S FINAL')
        say(f6.rstrip())
        j6 = [l for l in f6.splitlines() if l.startswith('-A INPUT ') and l.endswith(' -j OVPN_BAN6')]
        d6 = [l for l in f6.splitlines() if l.startswith('-A OVPN_BAN6 ') and l.endswith(' -j DROP')]
        say(f'    => IPv6 jumps to OVPN_BAN6: {len(j6)}, DROP rules in OVPN_BAN6: {len(d6)}')
        verdict('v6-race: the end state has a live IPv6 jump and both IPv6 DROP rules', len(j6) >= 1 and len(d6) == 2)
    finally:
        base_env.update(OVPN_BAN_IPV6='false', OVPN_BAN_IPV6_REQUIRED='false')


def v6req():
    say()
    say(f'=== v6req [{label}]: IPv6 required, ip6tables unusable (OVPN_IP6TABLES_BIN=false), listener moves to udp/1195: exit 3, nothing removed')
    fresh()
    show('baseline')
    base_env.update(OVPN_BAN_IPV6='true', OVPN_BAN_IPV6_REQUIRED='true')
    try:
        rc, err = start('1195', 'udp', {'OVPN_IP6TABLES_BIN': 'false'})
    finally:
        base_env.update(OVPN_BAN_IPV6='false', OVPN_BAN_IPV6_REQUIRED='false')
    final = fw()
    show('FINAL')
    say(f'exit {rc}: {err.splitlines()[0] if err else ""}')
    verdict('v6req: exit 3 (a required IPv6 chain cannot be created)', rc == 3)
    verdict('v6req: the UDP/1194 jump is still there (nothing was removed) and ten DROP rules and ten rows remain',
            any('--dport 1194' in j for j in jumps(final)) and len(drops(final)) == 10 and rows() == 10)


def late():
    say()
    say(f'=== race-late [{label}]: A (udp/1196) is stopped (SIGSTOP) as soon as it is spawned: before the state lock and before any firewall call; B (udp/1195) completes; A is resumed')
    fresh()
    show('baseline')
    a = start_bg('1196', 'udp')
    os.kill(a.pid, signal.SIGSTOP)
    rcb, errb = start('1195', 'udp')
    say(f'B exit {rcb}')
    show('after B, with A still stopped')
    os.kill(a.pid, signal.SIGCONT)
    _, a_err = a.communicate(timeout=60)
    final = fw()
    show('FINAL')
    say(f'A exit {a.returncode}: {" | ".join(a_err.splitlines()[-2:])}')
    say('firewall calls that changed INPUT, in order: ' + ' ; '.join(changes()))
    final_checks('race-late', final, a.returncode, False)
    verdict('race-late: the jump of A, the start that ran last, is the one that survives', [j for j in jumps(final)] == ['-A INPUT -p udp -m udp --dport 1196 -j OVPN_BAN'])


def deny():
    say()
    say(f'=== deny [{label}]: B (udp/1195) completes first, then A (udp/1196) runs with every insert of its jump refused')
    fresh()
    rcb, errb = start('1195', 'udp')
    say(f'B exit {rcb}')
    show('after B (B removed the UDP/1194 jump as stale)')
    rca, erra = start('1196', 'udp', {'OVPN_IPTABLES_BIN': 'race-iptables', 'RACE_MODE': 'deny'})
    final = fw()
    show('FINAL')
    say(f'A exit {rca}: {" | ".join(erra.splitlines()[-2:])}')
    say('A calls: ' + ' ; '.join(changes()))
    verdict("deny: B's working UDP/1195 jump is still there", any('--dport 1195' in j for j in jumps(final)))
    final_checks('deny', final, rca, True)


def vanish(mode):
    say()
    say(f'=== {mode} [{label}]: A (udp/1196) starts over the baseline; an outside actor removes the 1196 jump after A inserted it; later inserts refused')
    fresh()
    show('baseline')
    rc, err = start('1196', 'udp', {'OVPN_IPTABLES_BIN': 'race-iptables', 'RACE_MODE': mode})
    final = fw()
    show('FINAL')
    vanished = 'VANISHED' in calls.read_text()
    say(f'A exit {rc}: {" | ".join(err.splitlines()[-3:])}')
    say('A calls: ' + ' ; '.join(changes()))
    if not vanished:
        say('NOTE: this revision never reached the point where the jump is removed (it makes no such call)')
    verdict(f'{mode}: the UDP/1194 jump of the baseline was not traded for nothing', any('--dport 1194' in j for j in jumps(final)))
    final_checks(mode, final, rc, True if vanished else None)


def fault(name, port, protos, extra_jump=None):
    say()
    say(f'=== single start, injection "{name}" [{label}]: OVPN_BAN_PORT={port} OVPN_BAN_PROTOS="{protos}"')
    fresh()
    if extra_jump:
        sp.run(['iptables', '-w', '5', '-I', 'INPUT', '1', '-p', 'udp', '--dport', extra_jump, '-j', 'OVPN_BAN'], check=True)
    before = fw()
    sf = fingerprint(state)
    rc, err = start(port, protos, {'OVPN_IPTABLES_BIN': 'race-iptables', 'RACE_MODE': name})
    after = fw()
    c = calls.read_text()
    say(f'exit {rc}: {err.splitlines()[0] if err else ""}')
    say('refused: ' + ' ; '.join(l for l in c.splitlines() if l.startswith('REFUSED ')))
    show('after')
    verdict(f'{name}: exit 1', rc == 1)
    verdict(f'{name}: no delete, flush or chain delete was called', not any(l.startswith(('-w 5 -D ', '-w 5 -X ', '-w 5 -F ')) for l in c.splitlines()))
    verdict(f'{name}: the firewall is exactly as before (full listing compared)', before == after)
    verdict(f'{name}: the ban list is untouched (inode, mtime, sha256) and the UDP/1194 jump is still there', fingerprint(state) == sf and any('--dport 1194' in j for j in jumps(after)))


def stress():
    say()
    say(f'=== stress [{label}]: rounds of two starts (udp/1196 and udp/1195) at the same time, rounds of three (1195, 1196, udp tcp/1197); RACE_STRESS={os.environ.get("RACE_STRESS", "30,10")}')
    n2, n3 = (int(x) for x in os.environ.get('RACE_STRESS', '30,10').split(','))
    for kind, rounds, ports in (('two', n2, [('1196', 'udp'), ('1195', 'udp')]), ('three', n3, [('1195', 'udp'), ('1196', 'udp'), ('1197', 'udp tcp')])):
        end_jump = {}
        zero_final = nojump = listings = rc_bad = 0
        for r in range(rounds):
            fresh()
            samp = Sampler()
            samp.start()
            ps = []
            for i, (port, protos) in enumerate(ports):
                ps.append(start_bg(port, protos))
                time.sleep(0.03 * ((r + i) % 4))
            rcs = [p.wait(timeout=90) for p in ps]
            n, nj, fewer = samp.finish()
            listings += n
            nojump += nj
            rc_bad += sum(1 for x in rcs if x != 0)
            f = fw()
            js = jumps(f)
            if not js or len(drops(f)) != 10 or rows() != want_rows():
                zero_final += 1
            key = ','.join(sorted(re.findall(r'--dport (\d+)', j)[0] for j in js)) or 'NONE'
            end_jump[key] = end_jump.get(key, 0) + 1
        say(f'{kind}: {rounds} rounds, {listings} listings, listings with NO jump: {nojump}, rounds ending without a jump or without 10 rules/rows: {zero_final}, '
            f'non-zero exits: {rc_bad}, surviving jump ports: {end_jump}')
        verdict(f'stress {kind}: no round ended with zero jumps or a broken rule set, and no listing showed zero jumps', zero_final == 0 and nojump == 0)


def steady():
    say()
    say(f'=== steady [{label}]: three starts of the SAME scope at the same time: the one jump and ten rules never leave')
    fresh()
    samp = Sampler()
    samp.start()
    ps = [start_bg('1194', 'udp') for _ in range(3)]
    rcs = [p.wait(timeout=60) for p in ps]
    n, nj, fewer = samp.finish()
    final = fw()
    say(f'exits {rcs}; {n} listings, {nj} with no jump, {fewer} with fewer than 10 rules')
    verdict('steady: every start exited 0, the end state is the baseline, no listing was short', rcs == [0, 0, 0] and nj == 0 and fewer == 0 and len(jumps(final)) == 1)


say(f'=== environment: {sp.run(["iptables", "--version"], capture_output=True, text=True).stdout.strip()}, revision under test: {label}, '
    f'ovpn-ban.sh sha256 {hashlib.sha256(Path(tool).read_bytes()).hexdigest()[:16]}, {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}')
steps = {
    'race-plain': lambda: race('race-plain'),
    'race-refuse': lambda: race('race-refuse'),
    'race-late': late,
    'v6req': v6req,
    'v6-race': v6race,
    'deny': deny,
    'vanish-s': lambda: vanish('vanish-s'),
    'vanish-c': lambda: vanish('vanish-c'),
    'create': lambda: fault('create', '1194', 'udp'),
    'insert': lambda: fault('insert', '1194', 'udp tcp'),
    'scope': lambda: fault('scope', '1195', 'udp tcp'),
    'partial': lambda: fault('partial', '1195', 'udp tcp', '1195'),
    'steady': steady,
    'stress': stress,
}
for name in (wanted or list(steps)):
    steps[name]()
say()
say(f'=== SUMMARY [{label}]: failed verdicts={fails}')
sys.exit(min(fails, 100))
