#!/usr/bin/env python3
"""Run only inside the disposable Debian 13 QEMU guest made by vm.py.

The documented Bash block is executed byte-for-byte. Wrappers observe cp and
preflight then delegate to real binaries; sshd is never wrapped or replaced.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


ROOT = Path('/opt/vh-bundle')
EVIDENCE = Path('/root/vh-evidence/ssh-include')
PRIVATE = Path('/root/vh-private/include-test')
MAIN = Path('/etc/ssh/sshd_config')
DROPIN = Path('/etc/ssh/sshd_config.d/50-cloud-init.conf')
PAM = Path('/etc/pam.d/sshd')
ENTRY = Path('/usr/local/bin/vps-hardening')
INCLUDE = 'Include /etc/ssh/sshd_config.d/*.conf'
TOP = ('# Include-order fixture\nPasswordAuthentication no\n'
       'PermitRootLogin prohibit-password\nPubkeyAuthentication yes\n'
       'KbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nUseDNS no\n')


def write(path, data, mode=0o600):
    path.write_text(data, encoding='utf-8')
    path.chmod(mode)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True)


def metadata(path):
    info = path.stat()
    return {'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
            'mtime_ns': info.st_mtime_ns}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    require(os.geteuid() == 0, 'root required')
    require(Path('/root/vh-cloud-ready').is_file() and ROOT.is_dir(), 'disposable VM markers required')
    require('VERSION_ID="13"' in Path('/etc/os-release').read_text(), 'Debian 13 required')
    require(not ENTRY.exists(), 'do not replace an installed tool')
    require(not Path('/var/lib/vps-hardening/state').exists(), 'fresh guest required')
    EVIDENCE.mkdir(mode=0o700)
    PRIVATE.mkdir(mode=0o700)
    for path in (MAIN, DROPIN, PAM):
        shutil.copy2(path, PRIVATE / path.name)
    source = (ROOT / 'docs/troubleshooting.md').read_bytes()
    blocks = re.findall(rb'```bash\n(.*?)```', source, re.S)
    block = next(b for b in blocks if b.startswith(b"bash <<'BASH'\n"))
    command = EVIDENCE / 'document-command.sh'
    command.write_bytes(block)
    original = MAIN.read_text()
    require(original.splitlines().count(INCLUDE) == 1, 'one canonical Include required')
    before = TOP + original
    lines = before.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if line.rstrip('\n') == INCLUDE)
    after = lines[index] + ''.join(lines[:index] + lines[index + 1:])
    expected = PRIVATE / 'expected-candidate'
    write(expected, after)
    wrappers = PRIVATE / 'bin'
    wrappers.mkdir()
    write(wrappers / 'cp', '''#!/bin/bash
set -eu
printf '%s\\t%s\\n' "${@: -2:1}" "${@: -1}" >> "$TEST_CASE/copies.tsv"
exec /bin/cp "$@"
''', 0o755)
    write(ENTRY, '''#!/bin/bash
set -eu
[[ $# -eq 1 && $1 == preflight ]] || exit 90
/bin/cp /etc/ssh/sshd_config "$TEST_CASE/observed-by-preflight"
cmp -s /etc/ssh/sshd_config /root/vh-private/include-test/expected-candidate || exit 91
printf 'real preflight invoked\\n' >> "$TEST_CASE/preflight.trace"
exec /opt/vh-bundle/bin/vps-hardening "$@"
''', 0o755)
    environment = run(['dpkg-query', '-W', '-f=${Package} ${Version}\n',
                       'openssh-server', 'bash', 'coreutils', 'systemd']).stdout
    write(EVIDENCE / 'environment.txt', Path('/etc/os-release').read_text() + environment)
    summary = {'command_sha256': hashlib.sha256(block).hexdigest(),
               'source_sha256': hashlib.sha256(source).hexdigest(), 'cases': []}
    write(EVIDENCE / 'summary.json', json.dumps(summary, indent=2))
    try:
        for name in ('mismatch', 'preflight-failure', 'success'):
            case = EVIDENCE / name
            case.mkdir()
            write(MAIN, before)
            MAIN.chmod(0o640)
            shutil.copy2(PRIVATE / PAM.name, PAM)
            write(DROPIN, 'PasswordAuthentication ' + ('yes' if name == 'mismatch' else 'no') + '\n')
            if name == 'preflight-failure':
                require('pam_loginuid.so' in PAM.read_text(), 'PAM failure injection needs loginuid')
                write(PAM, ''.join(line for line in PAM.read_text().splitlines(keepends=True)
                                  if 'pam_loginuid.so' not in line), 0o644)
            baseline_meta = metadata(MAIN)
            run(['/usr/sbin/sshd', '-t'])
            actual_before = run(['/usr/sbin/sshd', '-T']).stdout
            candidate_probe = PRIVATE / 'candidate-probe'
            write(candidate_probe, after)
            actual_after = run(['/usr/sbin/sshd', '-T', '-f', str(candidate_probe)]).stdout
            require(('passwordauthentication yes\n' in actual_after) == (name == 'mismatch'),
                    'real OpenSSH must observe the intended Include precedence')
            require((actual_before == actual_after) == (name != 'mismatch'), 'configuration comparison setup')
            write(case / 'before-effective.txt', actual_before)
            write(case / 'candidate-effective.txt', actual_after)
            env = dict(os.environ, TEST_CASE=str(case), PATH=str(wrappers) + ':' + os.environ['PATH'])
            old_backups = set(Path('/root').glob('sshd-order.*'))
            result = subprocess.run(['bash', str(command)], env=env, capture_output=True,
                                    text=True, timeout=180)
            write(case / 'stdout.log', result.stdout)
            write(case / 'stderr.log', result.stderr)
            new_backups = set(Path('/root').glob('sshd-order.*')) - old_backups
            require(len(new_backups) == 1, 'one backup directory created')
            backup = new_backups.pop()
            shutil.copytree(backup, case / 'backup')
            writes = [line for line in (case / 'copies.tsv').read_text().splitlines()
                      if line.split('\t')[-1] == str(MAIN)]
            observed = case / 'observed-by-preflight'
            checks = {
                'exit_code': result.returncode == (0 if name == 'success' else 1),
                'write_count': len(writes) == {'mismatch': 0, 'preflight-failure': 2, 'success': 1}[name],
                'final_bytes': MAIN.read_bytes() == (after if name == 'success' else before).encode(),
                'original_backup': (backup / 'original').read_bytes() == before.encode(),
                'mode_uid_gid': all(metadata(MAIN)[k] == baseline_meta[k] for k in ('mode', 'uid', 'gid')),
                'preflight_observation': (not observed.exists() if name == 'mismatch'
                                          else observed.read_bytes() == after.encode()),
                'success_message': ('完成：Include 顺序已调整' in result.stdout) == (name == 'success'),
            }
            if name == 'mismatch':
                checks['diff_message'] = '+passwordauthentication yes' in result.stdout
                checks['mtime_unchanged'] = metadata(MAIN)['mtime_ns'] == baseline_meta['mtime_ns']
            if name == 'preflight-failure':
                fail_ids = re.findall(r'^\[FAIL\]\s+(\S+)', result.stdout, re.M)
                checks['real_failure_reason'] = fail_ids == ['sshd.loginuid']
                checks['restored_message'] = '已恢复主配置' in result.stderr
                checks['mtime_restored'] = metadata(MAIN)['mtime_ns'] == baseline_meta['mtime_ns']
            run(['/usr/sbin/sshd', '-t'])
            item = {'name': name, 'exit_code': result.returncode, 'main_writes': len(writes),
                    'checks': checks, 'before_metadata': baseline_meta, 'after_metadata': metadata(MAIN),
                    'before_sha256': hashlib.sha256(before.encode()).hexdigest(),
                    'after_sha256': hashlib.sha256(MAIN.read_bytes()).hexdigest()}
            summary['cases'].append(item)
            write(EVIDENCE / 'summary.json', json.dumps(summary, indent=2))
            require(all(checks.values()), json.dumps(item))
            print('PASS', name, 'exit=', result.returncode, 'main writes=', len(writes), flush=True)
    finally:
        for path in (MAIN, DROPIN, PAM):
            shutil.copy2(PRIVATE / path.name, path)
        ENTRY.unlink()
        run(['/usr/sbin/sshd', '-t'])
    summary['passed'] = True
    write(EVIDENCE / 'summary.json', json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
