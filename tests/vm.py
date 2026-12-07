#!/usr/bin/env python3
"""VM tests: run the tool in disposable QEMU guests.

Adapted from vps-tuning's tests/platform-vm.py. Suites:

  matrix    one guest: VT-01, the unhardened part of VT-50, the guest-side
            source address of forwarded connections and the sshd probe study
            for VO-2 (docs/verification-plan.md 3.3); then the M2 lifecycle:
            apply, refused and accepted confirmations, reboot (VT-10 to
            VT-15, VT-21, VT-24, VT-25, VT-62, VT-70, VT-71).
  recovery  overlays of one prepared guest: restore on timeout (VT-20,
            VT-21) and on reboot while pending (VT-22), with VT-25.
  negative  a prepared guest for VT-02 and VT-04, then one overlay disk per
            existing-host case S1-S4 (VT-03), plus the UFW path check in S2,
            and the failed apply of VT-23.
  hardened  one guest, hardened and confirmed: Fail2ban (VT-30 to VT-35),
            automatic updates (VT-40), then 3X-UI v3.10.2 (VT-55, VT-50,
            VT-71); then one overlay of it per drift (VT-51), and one each
            for rollback with 3X-UI (VT-61), port changes (VT-63) and apply
            on the applied host (VT-64).

The matrix flow ends with status and the rollback command (VT-60); the
negative suite also applies again after VT-23 (VT-64) and checks the release
installer on an overlay of its own (VT-72, local part).
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import tarfile
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / '.tmp/vm'
SSH_PORT = 2222
# Runner port -> guest port (verification plan 3.3).
FORWARDS = {SSH_PORT: 22, 12053: 2053, 10443: 443, 12096: 2096, 10080: 80, 18080: 8080}
LEGACY_COMMIT = '421de239195e26c6d718be4a15e19fc51ad119f6'  # released v0.1.2
XUI_COMMIT = '608ef4e4010bf83e2e78328e08f77efc051ad4d7'  # tag v3.10.2
# install.sh fetches x-ui.sh from the same tag; tests/guest/m1.sh checks it.
XUI_FILES = {
    'install.sh': '9684bae4f769b2127fcceceb4f200045657381311867529e6ba76c6b58e2825d',
}
VH = '/opt/vh-bundle/bin/vps-hardening'
# Ports opened in the lifecycle flow; tests/guest/m2.sh lists the UFW rules they give.
LIFECYCLE_OPEN = '--open 443/tcp --open 2096/tcp/ipv6 --open 8443/udp/ipv4'
# Ports of the hardened suite: the inbound and subscription ports of 3X-UI. They
# are added with ports once 3X-UI is installed (requirement D41); VT-64 applies
# again with them.
HARDENED_OPEN = '--open 443/tcp --open 2096/tcp'
# VT-51, one overlay each; tests/guest/m3.sh injects them.
DRIFTS = ('firewall-install', 'firewall-reinstall', 'iplimit', 'listen-all', 'bbr', 'ufw-rule', 'nftables',
          'other-firewall', 'sshd-dropin', 'sshd-match', 'ufw-framework', 'ufw-userrules', 'reboot-required', 'ufw-disable',
          'ufw-mask', 'shell-account')
APPLY_PROMPT = '两项都满足请输入 yes'.encode()
# update-fail2ban asks for one confirmation only (requirements D84).
UPDATE_PROMPT = '确认更新请输入 yes'.encode()
F2B_UPDATED = 'Fail2ban 已更新'
APPLIED = '加固已应用，等待确认'
PORTS_CHANGED = '端口变更已生效，等待确认'
# Key logins at least 2 s apart do not trigger Debian 13's penalties (VO-2).
PROBE_INTERVAL = 3
# Guest port -> runner port of the forwards above, for the reachability checks.
HTTP_PORTS = {443: 10443, 2096: 12096, 2053: 12053, 8080: 18080, 80: 10080}


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, **kwargs)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Timings:
    def __init__(self, path):
        self.path = path
        self.items = {}

    def measure(self, name, func, *args):
        start = time.monotonic()
        try:
            return func(*args)
        finally:
            self.items[name] = round(time.monotonic() - start, 1)
            self.path.write_text(json.dumps(self.items, indent=2))
            print(f'TIME {name} {self.items[name]}s', flush=True)


class Guest:
    """One boot of a guest disk, with the seed attached and ports forwarded."""

    def __init__(self, ctx, label, disk):
        self.ctx = ctx
        self.label = label
        self.disk = disk
        self.evidence = ctx.evidence / label
        self.evidence.mkdir()
        self.vm = None
        self.serial = None
        self.collected = False

    def __enter__(self):
        ctx = self.ctx
        fwd = ','.join(f'hostfwd=tcp:127.0.0.1:{host}-:{guest}' for host, guest in ctx.forwards.items())
        qemu = ['qemu-system-' + ('x86_64' if ctx.arch == 'amd64' else 'aarch64'),
                '-accel', 'kvm' if ctx.kvm else 'tcg', '-cpu', ctx.cpu]
        if ctx.arch == 'arm64':
            qemu += ['-machine', 'virt', '-bios', '/usr/share/qemu-efi-aarch64/QEMU_EFI.fd']
        qemu += ['-smp', str(ctx.vcpus), '-m', str(ctx.ram_mib), '-nographic',
                 '-drive', f'file={self.disk},if=virtio,format=qcow2',
                 '-drive', f'file={ctx.work / "seed.img"},if=virtio,format=raw',
                 '-nic', 'user,model=virtio-net-pci,' + fwd]
        self.serial = (self.evidence / 'serial.log').open('wb')
        self.vm = subprocess.Popen(qemu, stdout=self.serial, stderr=subprocess.STDOUT)
        return self

    def __exit__(self, exc_type, *exc):
        try:
            if self.vm.poll() is None:
                self.collect(strict=exc_type is None)
            elif exc_type is None and not self.collected:
                raise RuntimeError(f'{self.label}: QEMU exited before the guest evidence was collected')
        finally:
            if self.vm.poll() is None:
                self.vm.terminate()
                try:
                    self.vm.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    self.vm.kill()
                    self.vm.wait()
            self.serial.close()
        return False

    def ssh(self, command, **kwargs):
        return subprocess.run(self.ctx.ssh + [command], **kwargs)

    def login_ok(self, user='root'):
        return self.login_error(user) is None

    def login_error(self, user='root'):
        """None when a login as USER works, otherwise why it failed."""
        try:
            result = subprocess.run(self.ctx.ssh_as(user) + ['true'], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, timeout=60)
        except subprocess.TimeoutExpired:
            return 'no answer within 60 s'
        if result.returncode == 0:
            return None
        return result.stderr.decode(errors='replace').strip() or f'exit status {result.returncode}'

    def must_login(self, user, when):
        """VT-25: a real login with the identity that must work at this point."""
        if not self.login_ok(user):
            raise RuntimeError(f'{user} cannot log in {when}')
        print('PASS login as', user, when, flush=True)

    def wait(self, command='true', timeout=1800):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.vm.poll() is not None:
                raise RuntimeError(f'QEMU exited; see {self.label}/serial.log')
            try:
                result = self.ssh(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
            except subprocess.TimeoutExpired:
                continue
            if b'REMOTE HOST IDENTIFICATION HAS CHANGED' in result.stderr:
                raise RuntimeError('guest host key mismatch')
            if result.returncode == 0:
                return result.stdout.decode().strip()
            time.sleep(5)
        raise TimeoutError(f'guest {self.label} not ready; see serial.log')

    def ready(self):
        self.ctx.timings.measure(f'{self.label}.ready', self.wait, 'test -f /root/vh-cloud-ready')

    def boot_id(self):
        return self.wait('cat /proc/sys/kernel/random/boot_id')

    def wait_boot(self, old_boot_id):
        """Wait until the guest is back with a new boot ID."""
        deadline = time.monotonic() + 1800
        while self.boot_id() == old_boot_id:
            if time.monotonic() > deadline:
                raise TimeoutError(f'guest {self.label} did not reboot')
            time.sleep(5)

    def reboot(self):
        old = self.boot_id()
        self.ssh('systemctl reboot', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        self.ctx.timings.measure(f'{self.label}.reboot', self.wait_boot, old)

    def tool_status(self):
        return self.wait("awk -F= '$1 == \"status\" { print $2 }' /var/lib/vps-hardening/state")

    def wait_status(self, want, timeout):
        deadline = time.monotonic() + timeout
        while (status := self.tool_status()) != want:
            if time.monotonic() > deadline:
                raise TimeoutError(f'tool status is {status}, expected {want}')
            time.sleep(10)

    def upload(self, bundle):
        with bundle.open('rb') as f:
            run(self.ctx.ssh + ['rm -rf /opt/vh-bundle && install -d -m 0755 /opt/vh-bundle && '
                                'tar --no-same-owner -xf - -C /opt/vh-bundle'], stdin=f, timeout=120)

    def phase(self, name, *args, script='m1.sh', timeout=1800):
        words = (name,) + args
        title = ' '.join(words)
        print('START', self.label, title, flush=True)
        log_path = self.evidence / ('-'.join(words) + '.log')
        command = f'bash /opt/vh-bundle/tests/guest/{script} {title}'

        def body():
            with log_path.open('wb') as log:
                run(self.ctx.ssh + [command], stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        try:
            self.ctx.timings.measure(f'{self.label}.{title}', body)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            print(log_path.read_text(errors='replace'), flush=True)
            raise
        print('PASS', self.label, title, flush=True)

    def command(self, name, command, user='root', timeout=600):
        """Run one command in a new session; keep its output as evidence."""
        result = subprocess.run(self.ctx.ssh_as(user) + [command], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        output = result.stdout.decode(errors='replace')
        (self.evidence / f'{name}.log').write_text(output)
        print(f'--- {self.label} {name}: exit {result.returncode}\n{output}', flush=True)
        return result.returncode, output

    def interactive(self, name, command, on_text=None, timeout=1800):
        """Run COMMAND on a pseudo-terminal in a new root session and type
        "yes" when apply, ports, rollback or update-fail2ban asks for it, as
        the administrator would. ON_TEXT maps output text to a function called
        once when the text appears."""
        log_path = self.evidence / f'{name}.log'
        proc = subprocess.Popen(self.ctx.ssh_as('root', tty=True) + [command], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        watchdog = threading.Timer(timeout, proc.kill)
        watchdog.start()
        output = bytearray()
        waiting = dict(on_text or {})
        answered = False
        try:
            with log_path.open('wb') as log:
                while chunk := proc.stdout.read1(4096):
                    log.write(chunk)
                    log.flush()
                    output += chunk
                    if not answered and (APPLY_PROMPT in output or UPDATE_PROMPT in output):
                        proc.stdin.write(b'yes\n')
                        proc.stdin.flush()
                        answered = True
                    for text in [t for t in waiting if t.encode() in output]:
                        waiting.pop(text)()
            proc.wait()
        finally:
            watchdog.cancel()
            try:
                proc.stdin.close()
            except OSError:
                pass
        text = output.decode(errors='replace')
        print(f'--- {self.label} {name}: exit {proc.returncode}\n{text}', flush=True)
        return proc.returncode, text

    def collect(self, strict=True):
        """The guest's evidence as guest-evidence.tar. On a normal end (STRICT)
        an archive that could not be made or read fails the run, so that no
        completion marker stands for missing evidence (verification plan 6,
        requirements D60). After a failure, collect what can be and keep the
        original error."""
        self.collected = True
        path = self.evidence / 'guest-evidence.tar'
        try:
            with path.open('wb') as f:
                result = subprocess.run(self.ctx.ssh + ['tar -cf - -C /root vh-evidence'], stdout=f,
                                        stderr=subprocess.PIPE, timeout=60)
            if result.returncode != 0:
                raise RuntimeError(f'exit status {result.returncode}: '
                                   f'{result.stderr.decode(errors="replace").strip()[-200:]}')
            with tarfile.open(path) as tar:
                if not any(name.startswith('vh-evidence/') for name in tar.getnames()):
                    raise RuntimeError('the archive has no vh-evidence/')
        except Exception as e:
            message = f'{self.label}: guest evidence not collected: {e!r}'
            if strict:
                raise RuntimeError(message) from e
            print(message, flush=True)

    def poweroff(self):
        self.collect()
        self.ssh('systemctl poweroff', stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        self.vm.wait(timeout=600)


class Context:
    def __init__(self, args):
        self.platform = args.platform
        self.arch = args.arch
        self.guest_ssh_port = args.ssh_port
        self.runner_ssh_port = args.runner_ssh_port
        self.ssh_mode = (args.ssh_mode if args.ssh_mode != 'default' else
                         ('socket' if args.platform == 'ubuntu2404' else 'service'))
        self.forwards = {host: port for host, port in FORWARDS.items() if host != SSH_PORT}
        if self.runner_ssh_port in self.forwards:
            raise ValueError('runner SSH port conflicts with an HTTP forward')
        self.forwards[self.runner_ssh_port] = self.guest_ssh_port
        self.work = WORK
        self.work.mkdir(parents=True, exist_ok=False)
        os.chmod(self.work, 0o700)
        self.evidence = self.work / 'evidence'
        self.evidence.mkdir()
        self.timings = Timings(self.evidence / 'timings.json')
        self.kvm = os.access('/dev/kvm', os.R_OK | os.W_OK)
        self.cpu = 'host' if self.kvm else ('max' if self.arch == 'arm64' else 'qemu64')
        if not self.kvm and self.platform == 'ubuntu2404' and self.arch == 'arm64':
            # As in vps-tuning: Ubuntu's PAC instructions are too slow under the
            # default TCG QARMA5 implementation; use QEMU's faster one.
            self.cpu = 'max,pauth-impdef=on'
        self.vcpus, self.ram_mib = (2, 2048) if self.kvm else (2, 1536)
        (self.evidence / 'hypervisor.json').write_text(json.dumps({
            'platform': self.platform, 'arch': self.arch, 'acceleration': 'kvm' if self.kvm else 'tcg',
            'cpu': self.cpu, 'vcpus': self.vcpus, 'ram_mib': self.ram_mib,
            'guest_ssh_port': self.guest_ssh_port, 'runner_ssh_port': self.runner_ssh_port,
            'ssh_mode': self.ssh_mode}, indent=2))
        self.password = secrets.token_urlsafe(18)
        self.user = 'ubuntu' if self.platform.startswith('ubuntu') else 'debian'
        self.ssh_opts = []
        self.ssh = []
        # Other values that must not appear in the evidence (the panel's WebBasePath).
        self.private = []

    def image(self):
        spec = json.loads((ROOT / 'tests/platform-images.json').read_text())[self.platform][self.arch]
        (self.evidence / 'image.json').write_text(json.dumps(spec, indent=2))
        image = self.work / 'base.qcow2'
        urllib.request.urlretrieve(spec['url'], image)
        with image.open('rb') as f:
            digest = hashlib.file_digest(f, spec['algorithm']).hexdigest()
        if digest != spec['digest']:
            raise RuntimeError('official image checksum mismatch')
        return image

    def overlay(self, backing, name):
        disk = self.work / name
        run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(backing), str(disk), '12G'])
        return disk

    def seed(self):
        for name in ('client', 'host'):
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'vh-{name}', '-f', str(self.work / name)])
        # The "typical worst-case new host" of verification plan 3.2, written
        # explicitly instead of relying on image defaults.
        user_data = {
            'disable_root': False,
            'ssh_authorized_keys': [(self.work / 'client.pub').read_text().strip()],
            'ssh_keys': {'ed25519_private': (self.work / 'host').read_text(),
                         'ed25519_public': (self.work / 'host.pub').read_text().strip()},
            'write_files': [{'path': '/etc/ssh/sshd_config.d/50-cloud-init.conf', 'permissions': '0600',
                             'content': 'PasswordAuthentication yes\n'},
                            {'path': '/etc/ssh/sshd_config.d/01-vh-provider.conf', 'permissions': '0600',
                             'content': f'Port {self.guest_ssh_port}\n'},
                            {'path': '/root/vh-private/ssh-port', 'permissions': '0600',
                             'content': str(self.guest_ssh_port) + '\n'},
                            {'path': '/root/vh-private/ssh-mode', 'permissions': '0600',
                             'content': self.ssh_mode + '\n'},
                            # For the guest side of the password logins (VT-13); never archived.
                            {'path': '/root/vh-private/password', 'permissions': '0600',
                             'content': self.password}],
            # The default user gets the same password, so that VT-13 shows its
            # password login working before apply and failing after.
            'runcmd': [['sh', '-c', 'u=$(id -nu 1000) && printf "root:%s\\n%s:%s\\n" "$1" "$u" "$1" | chpasswd',
                        'sh', self.password],
                       ['sh', '-c', 'set -e; systemctl daemon-reload; '
                        + ('if systemctl cat ssh.socket >/dev/null 2>&1; then '
                           'systemctl disable --now ssh.socket; fi; systemctl enable ssh.service; '
                           'systemctl restart ssh.service' if self.ssh_mode == 'service' else
                           'systemctl stop ssh.service; systemctl enable ssh.socket; '
                           'systemctl restart ssh.socket; systemctl start ssh.service; '
                           'systemctl is-active --quiet ssh.socket')],
                       ['touch', '/root/vh-cloud-ready']],
        }
        (self.work / 'user-data').write_text('#cloud-config\n' + json.dumps(user_data))
        (self.work / 'meta-data').write_text('instance-id: vh-m1\nlocal-hostname: vh-ci\n')
        run(['cloud-localds', str(self.work / 'seed.img'), str(self.work / 'user-data'), str(self.work / 'meta-data')])
        (self.work / 'known-hosts').write_text(f'[127.0.0.1]:{self.runner_ssh_port} ' + (self.work / 'host.pub').read_text())
        # Shared by the tool's own tunnel command in VT-15, which brings its key options.
        self.ssh_opts = ['-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                         '-o', 'UserKnownHostsFile=' + str(self.work / 'known-hosts'),
                         '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR', '-p', str(self.runner_ssh_port)]
        self.ssh = self.ssh_as('root')

    def ssh_as(self, user, tty=False):
        return (['ssh', '-i', str(self.work / 'client'), '-o', 'IdentitiesOnly=yes'] + self.ssh_opts +
                (['-tt'] if tty else []) + [f'{user}@127.0.0.1'])

    def bundle(self, with_xui, with_legacy=False):
        """Tool, guest tests and (for S1) the verified 3X-UI fixture files."""
        path = self.work / 'bundle.tar'
        files = sorted([ROOT / 'install.sh'] + [
            p for d in ('bin', 'lib', 'tests/guest') for p in (ROOT / d).rglob('*') if p.is_file()])
        with tarfile.open(path, 'w') as tar:
            def add(name, data, mode):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, int(time.time())
                tar.addfile(info, io.BytesIO(data))
            dirs = set()
            for p in files:
                rel = p.relative_to(ROOT).as_posix()
                for parent in Path(rel).parents:
                    if str(parent) != '.':
                        dirs.add(parent.as_posix())
            for d in sorted(dirs) + (['fixtures', 'fixtures/3x-ui'] if with_xui else []):
                info = tarfile.TarInfo(d)
                info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, int(time.time())
                tar.addfile(info)
            for p in files:
                rel = p.relative_to(ROOT).as_posix()
                add(rel, p.read_bytes(), 0o755 if rel.startswith('bin/') or rel.endswith('.sh') else 0o644)
            if with_legacy:
                # Reproducible old-tool fixture from the pinned released commit,
                # never a live download. Refuse an unexpected base version.
                legacy_names = subprocess.check_output(
                    ['git', 'ls-tree', '-r', '--name-only', LEGACY_COMMIT, 'bin', 'lib', 'install.sh'],
                    cwd=ROOT, text=True).splitlines()
                legacy = {name: subprocess.check_output(['git', 'show', LEGACY_COMMIT + ':' + name], cwd=ROOT)
                          for name in legacy_names}
                if b"readonly VH_VERSION='0.1.2'" not in legacy['bin/vps-hardening']:
                    raise RuntimeError('legacy fixture requires the verified v0.1.2 base')
                for name, data in legacy.items():
                    # tar creates the parents when extracting these members.
                    add('fixtures/legacy/' + name, data, 0o755 if name.startswith('bin/')
                        or name == 'install.sh' else 0o644)
            if with_xui:
                for name, digest in XUI_FILES.items():
                    url = f'https://raw.githubusercontent.com/MHSanaei/3x-ui/{XUI_COMMIT}/{name}'
                    with urllib.request.urlopen(url, timeout=60) as response:
                        data = response.read()
                    if sha256(data) != digest:
                        raise RuntimeError(f'3X-UI {name} checksum mismatch')
                    add(f'fixtures/3x-ui/{name}', data, 0o644)
        return path

    def leak_scan(self):
        """No test password or client private key in any tool or guest output (VT-12, VT-50)."""
        needles = [self.password.encode()] + [
            line.encode() for line in (self.work / 'client').read_text().splitlines()
            if line and not line.startswith('-----')] + [value.encode() for value in self.private]
        for path in self.evidence.rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                if any(needle in data for needle in needles):
                    raise RuntimeError(f'test secret found in {path.relative_to(self.evidence)}')


def ssh_banner(port=SSH_PORT, timeout=5):
    """Connect to the forwarded SSH port, read the banner, close without authenticating."""
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(64).startswith(b'SSH-')
    except OSError:
        return False


def http_reachable(port, timeout=5):
    # QEMU accepts on the runner side first, so only a reply proves the guest answered.
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b'GET / HTTP/1.0\r\nHost: vh-test\r\n\r\n')
            return s.recv(64).startswith(b'HTTP/')
    except OSError:
        return False


def http_get(port, path, timeout=5):
    """Status code and body PATH returns from a server on the runner-side PORT,
    or (None, b''). A server that keeps the connection open is read until the timeout."""
    data = b''
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(f'GET {path} HTTP/1.0\r\nHost: vh-test\r\n\r\n'.encode())
            while len(data) < 1 << 20 and (chunk := s.recv(65536)):
                data += chunk
    except OSError:
        if not data:
            return None, b''
    head, _, body = data.partition(b'\r\n\r\n')
    words = head.split(b'\r\n')[0].split()
    try:
        return (int(words[1]) if len(words) > 1 and words[0].startswith(b'HTTP/') else None), body
    except ValueError:
        return None, b''


def forwarded_ports():
    """Which guest HTTP listeners answer through the QEMU forwards (VT-14)."""
    return {str(port): http_reachable(host) for port, host in HTTP_PORTS.items()}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)
    print('PASS', message, flush=True)


class Probe:
    """VT-25: a root key login every PROBE_INTERVAL seconds for a whole flow.

    A probe that fails is retried once a second later: on Debian 12 a new
    connection is reset while sshd re-executes itself on reload, which is not
    an interruption of the login path. Retries are counted in the evidence,
    with the error of the first attempt. Failures are allowed only in declared
    outage windows (reboots).
    """

    def __init__(self, guest, name):
        self.guest = guest
        self.name = name
        self.records = []
        self.windows = []
        # An exception that ended the probe thread, raised again in __exit__.
        self.error = None
        self.stopped = threading.Event()
        self.start = time.monotonic()
        # Offsets in the records count from here; the tool's log uses UTC.
        self.started_utc = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        self.thread = threading.Thread(target=self.run, daemon=True)

    def now(self):
        return round(time.monotonic() - self.start, 1)

    def run(self):
        try:
            while not self.stopped.is_set():
                began = self.now()
                error = self.guest.login_error()
                ok = error is None or (time.sleep(1) is None and self.guest.login_ok())
                self.records.append({'from': began, 'to': self.now(), 'ok': ok, 'retried': error is not None,
                                     'error': error})
                self.stopped.wait(PROBE_INTERVAL)
        except Exception as e:
            self.error = e

    def outage(self, reason):
        self.windows.append({'reason': reason, 'from': self.now(), 'to': None})

    def outage_over(self):
        self.windows[-1]['to'] = self.now()

    def expected(self, record):
        return any(w['from'] <= record['to'] and (w['to'] is None or record['from'] <= w['to'])
                   for w in self.windows)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, *exc):
        self.stopped.set()
        self.thread.join()
        failures = [r for r in self.records if not r['ok'] and not self.expected(r)]
        result = {'started_utc': self.started_utc, 'interval_s': PROBE_INTERVAL, 'probes': len(self.records),
                  'retried': sum(r['retried'] for r in self.records), 'outages': self.windows,
                  'unexpected_failures': failures, 'error': repr(self.error) if self.error else None,
                  'records': self.records}
        (self.guest.evidence / f'probe-{self.name}.json').write_text(json.dumps(result, indent=2))
        print(f'probe {self.name}: {result["probes"]} probes, {result["retried"]} retried, '
              f'{len(failures)} unexpected failures, outages {self.windows}', flush=True)
        if exc_type is None and self.error:
            raise RuntimeError(f'VT-25: the probe stopped after {len(self.records)} probes') from self.error
        if exc_type is None and failures:
            raise RuntimeError(f'VT-25: logins failed outside the outage windows: {failures}')
        return False


class UserSession:
    """VT-24: a session of the image's default user, opened before apply and
    kept open, that later tries confirm through sudo."""

    TRIGGER = '/run/vh-user-confirm'

    def __init__(self, ctx, guest):
        self.guest = guest
        self.log_path = guest.evidence / 'vt24-user-session.log'
        script = (f'cat /proc/self/sessionid >/tmp/vh-user-session && '
                  f'while [ ! -e {self.TRIGGER} ]; do sleep 1; done; '
                  f'sudo -n {VH} confirm; echo "confirm-rc=$?"')
        with self.log_path.open('wb') as log:
            self.proc = subprocess.Popen(ctx.ssh_as(ctx.user, tty=True) + [script], stdin=subprocess.PIPE,
                                         stdout=log, stderr=subprocess.STDOUT)
        guest.wait('test -s /tmp/vh-user-session', timeout=300)

    def confirm(self):
        self.guest.wait(f'touch {self.TRIGGER}')
        self.proc.wait(timeout=300)
        self.proc.stdin.close()
        output = self.log_path.read_text(errors='replace')
        print(f'--- {self.guest.label} vt24-user-session: exit {self.proc.returncode}\n{output}', flush=True)
        return output


def tunnel(ctx, template, path='/', name='tunnel'):
    """VT-15 and VT-55: the tunnel command the tool printed, with only its
    placeholders filled in, plus the test's host key and port options.
    Returns the status and body PATH gives through the tunnel; the evidence
    does not name the path."""
    command = (template.replace('<私钥>', str(ctx.work / 'client'))
               .replace('root@<VPS 地址>', 'root@127.0.0.1')
               .replace('<公网SSH端口>', str(ctx.runner_ssh_port)))
    argv = shlex.split(command)
    check(argv[:4] == ['ssh', '-p', str(ctx.runner_ssh_port), '-N']
          and argv[-1] == 'root@127.0.0.1', f'tunnel template: {template}')
    # Use the template port E itself; add only host-key/client test options.
    ssh_options = list(ctx.ssh_opts)
    port_index = ssh_options.index('-p')
    del ssh_options[port_index:port_index + 2]
    argv = argv[:1] + ssh_options + argv[1:]
    result = {'template': template, 'without_tunnel': http_get(8443, path)[0]}
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        status, body = None, b''
        for _ in range(60):
            if proc.poll() is not None:
                break
            status, body = http_get(8443, path)
            if status is not None:
                break
            time.sleep(1)
        result['with_tunnel'] = status
    finally:
        proc.terminate()
        _, err = proc.communicate(timeout=30)
        result['ssh_stderr'] = err.decode(errors='replace')
    (ctx.evidence / f'{name}.json').write_text(json.dumps(result, indent=2))
    check(result['without_tunnel'] is None, f'{name}: nothing on local port 8443 without the tunnel')
    return status, body


def lifecycle(ctx, guest):
    """The main flow (scenario A of design 7.5) on the matrix guest."""
    def m2(name, *args):
        guest.phase(name, *args, script='m2.sh')

    m2('m2-prepare')
    # Requirements D61: a second account apply has to deny.
    m2('m2-shell-account')
    m2('m2-baseline')
    m2('m2-listen', '443', '2096', '2053', '8080', '80')
    m2('m2-before')
    result = {'ports_before': forwarded_ports()}
    check(all(result['ports_before'].values()), 'every test port answers before apply (control)')
    with Probe(guest, 'lifecycle') as probe:
        session = UserSession(ctx, guest)
        # VT-24 case 1: confirm in the session that ran apply.
        status, output = guest.interactive(
            'vt10-apply', f'{VH} apply {LIFECYCLE_OPEN}; echo "apply-rc=$?"; {VH} confirm; echo "confirm-rc=$?"')
        check('apply-rc=0' in output and APPLIED in output, 'VT-10: apply finished and awaits confirmation')
        check('confirm-rc=1' in output and '这是执行 apply 的会话' in output,
              'VT-24: confirm in the session that ran apply is refused')
        template = next(line.strip() for line in output.splitlines() if line.strip().startswith('ssh -p <公网SSH端口> -N -L'))
        guest.must_login('root', 'while pending')
        # VT-24 case 2: the default user's session from before apply, through sudo.
        output = session.confirm()
        check('confirm-rc=1' in output and '确认必须在以 root 登录的会话中执行' in output,
              'VT-24: confirm through sudo from the default user is refused')
        guest.phase('m2-pending', script='m2.sh')
        status, output = guest.command('vt60-status-pending', f'{VH} status')
        check(status == 0 and '状态：待确认' in output and '确认截止' in output,
              'FR-13: status shows the pending change and its deadline')
        # VT-10 and VT-21: confirm from a new root session after the apply session closed.
        status, output = guest.command('vt10-confirm', f'{VH} confirm')
        check(status == 0 and '已确认' in output, 'VT-10: confirm from a new root session, then verify passes')
        guest.must_login('root', 'after confirm')
        # VT-24 case 3: nothing left to confirm.
        status, output = guest.command('vt24-confirm-again', f'{VH} confirm')
        check(status == 1 and '当前没有待确认的变更' in output, 'VT-24: confirm with nothing pending is refused')
        m2('m2-applied')
        status, output = guest.command('vt60-status-applied', f'{VH} status')
        check(status == 0 and '状态：已应用' in output and '受管文件' in output and 'ssh -p <公网SSH端口> -N -L' in output,
              'FR-13: status shows the record, the managed files and the tunnel command')
        result['ports_after'] = forwarded_ports()
        check(result['ports_after'] == {'443': True, '2096': False, '2053': False, '8080': False, '80': False},
              f'VT-14: through the forwards only 443 answers: {result["ports_after"]}')
        m2('m2-panel-loopback')
        status, _ = tunnel(ctx, template)
        check(status == 200, 'VT-15: the panel answers 200 through the tunnel')
        probe.outage('reboot')
        guest.reboot()
        probe.outage_over()
        guest.must_login('root', 'after the reboot')
        m2('m2-rebooted')
        # VT-60: the rollback command after apply, confirm and a reboot.
        status, output = guest.command('vt60-rollback-no-tty', f'{VH} rollback')
        check(status == 2 and '必须在交互终端中运行' in output, 'VT-60: rollback without a terminal is refused')
        status, output = guest.interactive('vt60-rollback', f'{VH} rollback; echo "rollback-rc=$?"')
        check('rollback-rc=0' in output and '已恢复到应用前的配置' in output and '软件包保留' in output,
              'VT-60: rollback restored the configuration and lists the kept packages')
        check('[WARN] rollback.password' in output, 'VT-60: rollback warned that password logins come back')
        guest.must_login('root', 'after the rollback')
        guest.must_login(ctx.user, 'after the rollback')
        m2('m2-rolled-back', 'manual')
        status, output = guest.command('vt60-status-rolled-back', f'{VH} status')
        check(status == 0 and '状态：已回滚' in output and '手工回滚' in output, 'FR-13: status shows the rollback')
        status, output = guest.interactive('vt60-rollback-again', f'{VH} rollback; echo "rollback-rc=$?"')
        check('rollback-rc=1' in output and '已经回滚' in output, 'VT-60: a second rollback is refused')
    (ctx.evidence / 'lifecycle.json').write_text(json.dumps(result, indent=2))


def source_address(ctx, guest):
    """Address the guest sees for a forwarded connection (verification plan 3.3)."""
    line = guest.wait('printf "%s" "$SSH_CONNECTION"')
    source = line.split()[0]
    result = {'ssh_connection': line, 'source': source,
              'loopback': source in ('127.0.0.1', '::1') or source.startswith('127.')}
    (ctx.evidence / 'source-address.json').write_text(json.dumps(result, indent=2))
    if result['loopback']:
        raise RuntimeError(f'forwarded connections arrive from loopback ({source})')
    print('PASS source address of forwarded connections:', source, flush=True)


def probe_study(ctx, guest):
    """VO-2: which reachability probes trigger sshd's PerSourcePenalties."""
    since = guest.wait('date +%s')
    result = {}

    def raw(count, interval):
        seen = 0
        for _ in range(count):
            seen += ssh_banner(ctx.runner_ssh_port)
            time.sleep(interval)
        return seen

    def recovery(limit=600):
        start = time.monotonic()
        while time.monotonic() - start < limit:
            if guest.login_ok():
                return round(time.monotonic() - start, 1)
            time.sleep(5)
        return None

    result['burst'] = {'connections': 30, 'interval_s': 0.1, 'banners': raw(30, 0.1)}
    result['burst']['login_right_after'] = guest.login_ok()
    result['burst']['recovery_s'] = recovery()
    time.sleep(20)
    result['slow'] = {'connections': 20, 'interval_s': 2, 'banners': raw(20, 2)}
    result['slow']['login_right_after'] = guest.login_ok()
    result['slow']['recovery_s'] = recovery()
    logins = 0
    for _ in range(10):
        logins += guest.login_ok()
        time.sleep(0.5)
    result['key_logins'] = {'logins': 10, 'interval_s': 0.5, 'succeeded': logins}
    guest.wait(timeout=900)
    result['sshd_version'] = guest.wait("dpkg-query -W -f '${Version}' openssh-server")
    result['sshd_penalty_settings'] = guest.wait(
        "/usr/sbin/sshd -T -C user=root,host=x.invalid,addr=192.0.2.1 | grep -i persourcepenalt || true")
    result['sshd_log'] = guest.wait(
        f"journalctl -u ssh.service --since @{since} --no-pager -o short-iso"
        " | grep -iE 'penalt|drop connection|MaxStartups' || true").splitlines()
    (ctx.evidence / 'probe-study.json').write_text(json.dumps(result, indent=2))
    print('probe study:', json.dumps({k: v for k, v in result.items() if k != 'sshd_log'}), flush=True)


def matrix(ctx, image):
    disk = ctx.overlay(image, 'disk.qcow2')
    with Guest(ctx, 'matrix', disk) as guest:
        guest.ready()
        guest.upload(ctx.bundle(with_xui=False))
        guest.phase('prepare')
        source_address(ctx, guest)
        guest.phase('matrix')
        ctx.timings.measure('matrix.probe-study', probe_study, ctx, guest)
        ctx.timings.measure('matrix.lifecycle', lifecycle, ctx, guest)


def recovery(ctx, image):
    """Scenarios B (timeout) and C (reboot while pending) of design 7.5."""
    prepared = ctx.overlay(image, 'prepared.qcow2')
    with Guest(ctx, 'base', prepared) as guest:
        guest.ready()
        guest.upload(ctx.bundle(with_xui=False))
        guest.phase('prepare')
        guest.phase('m2-prepare', script='m2.sh')
        guest.poweroff()

    # VT-20 and VT-21: the apply session ends right after apply; nobody confirms.
    with Guest(ctx, 'timeout', ctx.overlay(prepared, 'timeout.qcow2')) as guest:
        guest.ready()
        guest.phase('m2-baseline', script='m2.sh')
        guest.phase('m2-listen', '8080', script='m2.sh')
        check(http_reachable(18080), 'port 8080 answers before apply (control)')
        with Probe(guest, 'timeout'):
            status, output = guest.interactive('vt20-apply', f'{VH} apply --open 443/tcp --confirm-timeout 3')
            applied = time.monotonic()
            check(status == 0 and APPLIED in output, 'VT-20: apply finished with a 3-minute confirmation time')
            guest.must_login('root', 'while pending')
            check(not http_reachable(18080), 'VT-20: UFW drops port 8080 while pending')
            # Package installs and upgrades reload the service manager. A
            # reload in the middle of the wait must not move the restore later;
            # m2-rolled-back checks when it started (detailed design 2.7).
            time.sleep(max(0.0, applied + 90 - time.monotonic()))
            status, _ = guest.command('vt20-daemon-reload', 'systemctl daemon-reload')
            check(status == 0 and time.monotonic() - applied < 150,
                  'VT-20: the service manager reloaded well before the confirmation time')
            # The restore starts after 3 minutes; under emulation it can take several more.
            ctx.timings.measure('timeout.restore', guest.wait_status, 'rolled-back', 900)
            guest.must_login('root', 'after the timeout restore')
            guest.must_login(ctx.user, 'after the timeout restore')
            guest.phase('m2-rolled-back', 'timeout', script='m2.sh')
            check(http_reachable(18080), 'VT-20: port 8080 answers again after the restore')

    # VT-22: reboot from the session that ran apply, while the change is pending.
    with Guest(ctx, 'reboot', ctx.overlay(prepared, 'reboot.qcow2')) as guest:
        guest.ready()
        guest.phase('m2-baseline', script='m2.sh')
        with Probe(guest, 'reboot') as probe:
            boot_id = guest.boot_id()
            status, output = guest.interactive(
                'vt22-apply', f'{VH} apply --open 443/tcp && systemctl reboot',
                on_text={APPLIED: lambda: probe.outage('reboot')})
            check(APPLIED in output, 'VT-22: apply finished, then the same session rebooted')
            ctx.timings.measure('reboot.boot', guest.wait_boot, boot_id)
            probe.outage_over()
            guest.must_login('root', 'after the reboot')
            guest.must_login(ctx.user, 'after the reboot')
            guest.phase('m2-rolled-back', 'boot', script='m2.sh')


def negative(ctx, image):
    prepared = ctx.overlay(image, 'prepared.qcow2')
    with Guest(ctx, 'base', prepared) as guest:
        guest.ready()
        guest.upload(ctx.bundle(with_xui=True))
        guest.phase('prepare')
        guest.phase('negative')
        guest.poweroff()
    for case in ('s1', 's2', 's3', 's4'):
        with Guest(ctx, case, ctx.overlay(prepared, case + '.qcow2')) as guest:
            guest.ready()
            if case != 's2':
                guest.phase(case)
                continue
            # The guest sees forwarded traffic from the QEMU gateway, so UFW
            # must filter it: 2096 answers before UFW is enabled and not after.
            guest.phase('s2-listen')
            before = {port: http_reachable(host) for host, port in ((18080, 8080), (12096, 2096))}
            guest.phase('s2')
            after = {port: http_reachable(host) for host, port in ((18080, 8080), (12096, 2096))}
            result = {'before_ufw': before, 'after_ufw': after}
            (ctx.evidence / 'ufw-path.json').write_text(json.dumps(result, indent=2))
            if result != {'before_ufw': {8080: True, 2096: True}, 'after_ufw': {8080: True, 2096: False}}:
                raise RuntimeError(f'unexpected UFW path result: {result}')
            print('PASS UFW filters forwarded connections:', result, flush=True)

    # VT-23: apply fails after the restore is armed; everything it did is undone.
    with Guest(ctx, 'vt23', ctx.overlay(prepared, 'vt23.qcow2')) as guest:
        guest.ready()
        guest.phase('vt23-setup', script='m2.sh')
        guest.phase('m2-baseline', script='m2.sh')
        with Probe(guest, 'vt23'):
            status, output = guest.interactive('vt23-apply', f'{VH} apply --open 443/tcp')
            check(status == 1 and '正在恢复应用前的配置' in output and '已恢复到应用前的配置' in output,
                  'VT-23: apply failed, restored, exit status 1')
            guest.must_login('root', 'after the failed apply')
            guest.must_login(ctx.user, 'after the failed apply')
            guest.phase('m2-rolled-back', 'failure', script='m2.sh')
            # VT-64: once the cause is gone, apply runs the normal flow again.
            guest.phase('m4-unmask', script='m4.sh')
            vt27_apply(guest)
            status, output = guest.interactive('vt64-reapply', f'{VH} apply --open 443/tcp')
            check(status == 0 and APPLIED in output, 'VT-64: apply after the rolled-back failure awaits confirmation')
            status, output = guest.command('vt64-reapply-confirm', f'{VH} confirm')
            check(status == 0 and '已确认' in output, 'VT-64: confirm from a new root session, then verify passes')
            guest.phase('m4-reapplied', script='m4.sh')
            vt27_ports(guest)
            vt27_rollback(ctx, guest)

    # Requirements D108: the block some provider images put before the drop-in
    # Include, with the drop-in's own values, no longer stops apply.
    with Guest(ctx, 'include', ctx.overlay(prepared, 'include.qcow2')) as guest:
        guest.ready()
        guest.phase('include-setup', script='m2.sh')
        status, output = guest.interactive('include-apply', f'{VH} apply')
        check(status == 0 and APPLIED in output, 'D108: apply with the block before the Include awaits confirmation')
        status, output = guest.command('include-confirm', f'{VH} confirm')
        check(status == 0 and '已确认' in output, 'D108: confirm from a new root session')
        guest.must_login('root', 'after confirming with the block before the Include')
        guest.phase('include-applied', script='m2.sh')

    # VT-72, local part: the release installer on a host the tool never touched.
    with Guest(ctx, 'vt72', ctx.overlay(prepared, 'vt72.qcow2')) as guest:
        guest.ready()
        guest.phase('m4-installer', script='m4.sh')


def vt27_apply(guest):
    """VT-27: apply whose snapshot copy or marker write fails stops before any
    change, or restores everything (requirements D55)."""
    def m4(*args):
        guest.phase(*args, script='m4.sh')
    m4('vt27-before', 'apply')
    m4('vt27-fault', 'snapshot')
    status, output = guest.interactive('vt27-apply-snapshot', f'{VH} apply --open 443/tcp')
    m4('vt27-fault', 'off')
    check(status == 1 and '无法记录受管文件的快照' in output and '正在恢复应用前的配置' not in output,
          'VT-27: apply whose snapshot copy fails stops before any change, exit status 1')
    m4('vt27-same', 'apply', 'prepare')
    m4('vt27-fault', 'marker-session')
    status, output = guest.interactive('vt27-apply-marker', f'{VH} apply --open 443/tcp')
    m4('vt27-fault', 'off')
    check(status == 1 and '无法布置自动恢复' in output and '已恢复到应用前的配置' in output,
          'VT-27: apply whose marker write fails restores everything, exit status 1')
    guest.must_login('root', 'after the failed arming')
    m4('vt27-same', 'apply', 'changing')


def vt27_ports(guest):
    """VT-27: ports whose snapshot copy fails changes no rule; a confirm that
    fails to disable the boot unit or to write its records can be run again."""
    def m4(*args):
        guest.phase(*args, script='m4.sh')
    m4('vt27-before', 'ports')
    m4('vt27-fault', 'ports-snapshot')
    status, output = guest.interactive('vt27-ports-snapshot', f'{VH} ports --add 8443/tcp')
    m4('vt27-fault', 'off')
    check(status == 1 and '无法记录 UFW 规则文件的快照' in output,
          'VT-27: ports whose snapshot copy fails changes no rule, exit status 1')
    m4('vt27-same', 'ports', 'ports')
    status, output = guest.interactive('vt27-ports', f'{VH} ports --add 8443/tcp')
    check(status == 0 and PORTS_CHANGED in output, 'VT-27: the port change awaits confirmation')
    for fault, boot in (('boot-disable', 'enabled'), ('state-write', 'disabled')):
        m4('vt27-fault', fault)
        status, output = guest.command(f'vt27-confirm-{fault}', f'{VH} confirm')
        m4('vt27-fault', 'off')
        check(status == 3 and '状态仍为待确认' in output and '请重新执行 confirm' in output,
              f'VT-27: confirm with {fault} failing exits 3 and says to run it again')
        m4('vt27-unconfirmed', boot)
    status, output = guest.command('vt27-confirm', f'{VH} confirm')
    check(status == 0 and '已确认' in output, 'VT-27: confirm run again completes, then verify passes')
    m4('vt27-confirmed')


def vt27_rollback(ctx, guest):
    """VT-27: rollback that cannot write its records says so and leaves the
    state file as it was; rolling back again completes."""
    def m4(*args):
        guest.phase(*args, script='m4.sh')
    m4('vt27-state', 'save')
    m4('vt27-fault', 'state-write')
    status, output = guest.interactive('vt27-rollback-record', f'{VH} rollback')
    m4('vt27-fault', 'off')
    check(status == 1 and '恢复未全部完成（状态记录）' in output,
          'VT-27: rollback that cannot write its records says so, exit status 1')
    m4('vt27-state', 'kept')
    guest.must_login('root', 'after the rollback without its records')
    status, output = guest.interactive('vt27-rollback', f'{VH} rollback')
    check(status == 0 and '已恢复到应用前的配置' in output, 'VT-27: rollback run again completes')
    m4('vt27-rolled-back')
    guest.must_login('root', 'after the second rollback')
    guest.must_login(ctx.user, 'after the second rollback')


def panel(ctx, guest, template):
    """VT-55: 3X-UI's login page at its WebBasePath, through the tunnel the
    tool printed. The path is read here and kept out of the evidence."""
    base = guest.wait("/usr/local/x-ui/x-ui setting -show true | sed -n 's/^webBasePath: //p'")
    check(base.startswith('/') and base.endswith('/') and len(base) > 2, 'VT-55: the panel has a WebBasePath')
    ctx.private.append(base)
    status, body = tunnel(ctx, template, base, 'panel-tunnel')
    title = body.split(b'<title>', 1)[-1].split(b'</title>', 1)[0][:80].decode(errors='replace')
    (ctx.evidence / 'panel-tunnel-page.json').write_text(json.dumps({'status': status, 'title': title}, indent=2))
    check(status == 200 and title == 'Sign in', f'VT-55: the WebBasePath returns the login page ({status}, {title!r})')


def hardened(ctx, image):
    """M3 on a guest hardened and confirmed as an administrator would, with
    only P/tcp until 3X-UI is installed and its ports are added (requirement
    D41); then VT-51 on overlays of its disk after VT-55."""
    disk = ctx.overlay(image, 'disk.qcow2')
    with Guest(ctx, 'hardened', disk) as guest:
        def m3(name, *args):
            guest.phase(name, *args, script='m3.sh')
        guest.ready()
        guest.upload(ctx.bundle(with_xui=True))
        guest.phase('prepare')
        guest.phase('m2-prepare', script='m2.sh')
        guest.phase('m2-baseline', script='m2.sh')
        # VT-36: failures in the journal before apply installs fail2ban.
        m3('m3-backlog-before')
        with Probe(guest, 'hardened') as probe:
            status, output = guest.interactive('apply', f'{VH} apply')
            check(status == 0 and APPLIED in output, 'apply finished and awaits confirmation')
            template = next(line.strip() for line in output.splitlines() if line.strip().startswith('ssh -p <公网SSH端口> -N -L'))
            status, output = guest.command('confirm', f'{VH} confirm')
            check(status == 0 and '已确认' in output, 'confirm from a new root session, then verify passes')
            guest.phase('m4-flow-ssh-only', script='m4.sh')
            for name in ('m3-backlog', 'm3-fail2ban', 'm3-regex', 'm3-ban', 'm3-manual-ban', 'm3-agent', 'm3-updates',
                         'm3-journald'):
                m3(name)
            vt38(guest)
            m3('m3-xui')
            status, output = guest.interactive(
                'xui-ports', f'{VH} ports --add 443/tcp --add 2096/tcp; echo "ports-rc=$?"')
            check('ports-rc=0' in output and PORTS_CHANGED in output, 'the 3X-UI ports await confirmation')
            status, output = guest.command('xui-ports-confirm', f'{VH} confirm')
            check(status == 0 and '已确认，端口变更生效' in output, 'confirm the 3X-UI ports from a new root session')
            guest.phase('m4-flow-ports-added', script='m4.sh')
            panel(ctx, guest, template)
            probe.outage('reboot')
            guest.reboot()
            probe.outage_over()
            guest.must_login('root', 'after the reboot')
            m3('m3-xui-rebooted')
        guest.poweroff()
    for drift in DRIFTS:
        with Guest(ctx, f'vt51-{drift}', ctx.overlay(disk, f'vt51-{drift}.qcow2')) as guest:
            guest.ready()
            guest.phase('m3-drift', drift, script='m3.sh')
    # VT-65 runs first on the VT-61 overlay: once it has put the keys and the
    # drop-in back, the rollback of VT-61 is its control.
    for name, cases in (('vt61', (vt65, vt61)), ('vt63', (vt63,)), ('vt64', (vt64,))):
        with Guest(ctx, name, ctx.overlay(disk, f'{name}.qcow2')) as guest:
            guest.ready()
            guest.phase('m4-setup', script='m4.sh')
            for case in cases:
                case(ctx, guest)


def vt38(guest):
    """VT-38 (requirements D84): a host hardened by v0.2.0, simulated in the
    m3-f2b-old phase, which also leaves a file in jail.d that the
    configuration check rejects. The first update fails that check and puts
    the old file back; the second, without it, updates."""
    def m3(name):
        guest.phase(name, script='m3.sh')
    m3('m3-f2b-old')
    status, output = guest.interactive('vt38-update-broken', f'{VH} update-fail2ban; echo "update-rc=$?"')
    check('update-rc=1' in output and 'Fail2ban 配置检查失败' in output and '已恢复原来的 jail 文件' in output,
          'VT-38: a failed configuration check puts the old jail file back')
    m3('m3-f2b-restored')
    status, output = guest.interactive('vt38-update', f'{VH} update-fail2ban; echo "update-rc=$?"')
    check('update-rc=0' in output and F2B_UPDATED in output, 'VT-38: update-fail2ban writes the current journalmatch')
    m3('m3-f2b-updated')


def vt65(ctx, guest):
    """VT-65: rollback checks root's keys under the configuration it leaves
    (requirements D60). With the keys only in a file that the changed drop-in
    names, it refuses before asking anything and changes nothing."""
    guest.phase('vt65-keys-moved', script='m4.sh')
    # A connection right after sshd reloads can be reset (design 8.4).
    guest.wait()
    guest.must_login('root', 'with the keys in the file the drop-in names')
    status, output = guest.interactive('vt65-rollback', f'{VH} rollback; echo "rollback-rc=$?"')
    check('rollback-rc=1' in output and '[FAIL] root.keys' in output and '回滚前检查有不符合项' in output
          and APPLY_PROMPT.decode() not in output,
          'VT-65: rollback refuses: root has no usable key under the configuration it would leave')
    check('[PASS] rollback.sshd' in output, 'VT-65: the other values of that configuration pass')
    guest.phase('vt65-restored', script='m4.sh')
    guest.wait()
    guest.must_login('root', 'with the keys and the drop-in put back')


def vt61(ctx, guest):
    """VT-61: the rollback command with 3X-UI installed leaves 3X-UI as it is."""
    guest.phase('m4-xui-record', script='m4.sh')
    with Probe(guest, 'vt61'):
        status, output = guest.interactive('vt61-rollback', f'{VH} rollback; echo "rollback-rc=$?"')
        check('rollback-rc=0' in output and '已恢复到应用前的配置' in output, 'VT-61: rollback finished')
        guest.must_login('root', 'after the rollback')
        guest.must_login(ctx.user, 'after the rollback')
    guest.phase('m2-rolled-back', 'manual', script='m2.sh')
    guest.phase('m4-xui-kept', script='m4.sh')


def vt63(ctx, guest):
    """VT-63: refused port changes, one confirmed, one left to time out."""
    def m4(*args):
        guest.phase(*args, script='m4.sh')
    guest.phase('m2-listen', '443', '2096', '8443', '9443', script='m2.sh')
    m4('m4-ports-before')
    m4('m4-ports-refused')
    with Probe(guest, 'vt63'):
        status, output = guest.interactive(
            'vt63-ports', f'{VH} ports --add 8443/tcp --remove 2096/tcp; echo "ports-rc=$?"')
        check('ports-rc=0' in output and PORTS_CHANGED in output, 'VT-63: the port change awaits confirmation')
        guest.must_login('root', 'while the port change is pending')
        status, output = guest.command('vt63-confirm', f'{VH} confirm')
        check(status == 0 and '已确认，端口变更生效' in output, 'VT-63: confirm from a new root session, then verify passes')
        m4('m4-ports-changed')
        status, output = guest.interactive(
            'vt63-ports-unconfirmed', f'{VH} ports --add 9443/tcp --confirm-timeout 3; echo "ports-rc=$?"')
        check('ports-rc=0' in output and PORTS_CHANGED in output, 'VT-63: a second port change awaits confirmation')
        m4('m4-ports-pending')
        ctx.timings.measure('vt63.restore', guest.wait_status, 'applied', 900)
        guest.must_login('root', 'after the port restore')
        m4('m4-ports-restored')


def vt64(ctx, guest):
    """VT-64: apply on the applied host changes nothing; other inputs and drift are refused."""
    def m4(*args):
        guest.phase(*args, script='m4.sh')
    m4('m4-record')
    status, output = guest.interactive('vt64-apply-again', f'{VH} apply {HARDENED_OPEN}; echo "apply-rc=$?"')
    check('apply-rc=0' in output and '未做任何变更' in output and APPLY_PROMPT.decode() not in output,
          'VT-64: apply on the applied host exits 0 without asking or changing anything')
    m4('m4-unchanged', 'again', 'm4-record')
    status, output = guest.interactive('vt64-apply-other', f'{VH} apply --open 443/tcp; echo "apply-rc=$?"')
    check('apply-rc=1' in output and '[FAIL] apply.inputs' in output, 'VT-64: apply with other inputs is refused')
    m4('m4-unchanged', 'other', 'm4-record')
    m4('m4-ufw-drift')
    status, output = guest.interactive('vt64-apply-drift', f'{VH} apply {HARDENED_OPEN}; echo "apply-rc=$?"')
    check('apply-rc=1' in output and '[FAIL] ufw.rules' in output and '[FAIL] ufw.userrules' in output,
          'VT-64: apply on a drifted host is refused')
    m4('m4-unchanged', 'drift', 'm4-ufw-drift')


def non22(ctx, image):
    """D64 cases not covered by parameterizing the existing four suites.

    P=22 runs an actual v0.1.2 installation and upgrade fixture (VT-98 A/B),
    and the isolated fixture where new code restores old pending (VT-98 C).
    P!=22 covers effective endpoints, confirmation guards and recovery errors.
    Runtime results are separate from simply having these test definitions.
    """
    prepared = ctx.overlay(image, 'non22-prepared.qcow2')
    with Guest(ctx, 'non22-base', prepared) as guest:
        guest.ready()
        guest.upload(ctx.bundle(with_xui=False, with_legacy=ctx.guest_ssh_port == 22))
        guest.phase('prepare')
        guest.phase('m2-prepare', script='m2.sh')
        if ctx.guest_ssh_port == 22:
            guest.phase('legacy-install', script='non22.sh')
        else:
            guest.phase('endpoint-cases', script='non22.sh')
        guest.poweroff()

    if ctx.guest_ssh_port == 22:
        legacy_upgrade(ctx, prepared)
        return

    with Guest(ctx, 'explicit-address', ctx.overlay(prepared, 'explicit-address.qcow2')) as guest:
        guest.ready()
        guest.phase('service-mode', script='non22.sh')
        guest.phase('endpoint-explicit', script='non22.sh')
        guest.phase('endpoint-positive', 'explicit-address', script='non22.sh')
        for argument in ('port', 'explicit', 'unit-port', 'environment-port', 'environment-listen'):
            guest.phase('endpoint-argument', argument, script='non22.sh')
            guest.phase('endpoint-positive', argument, script='non22.sh')
        guest.must_login('root', 'with explicit ListenAddress P and raw Port=22')
        guest.phase('m2-baseline', script='m2.sh')
        status, output = guest.interactive('vt91-environment-apply', f'{VH} apply')
        check(status == 0 and APPLIED in output, 'VT-91: quoted EnvironmentFile endpoint applies')
        status, _ = guest.command('vt91-environment-confirm', f'{VH} confirm')
        check(status == 0, 'VT-91: quoted EnvironmentFile endpoint confirms')
        guest.phase('record', 'environment', script='non22.sh')
        status, _ = guest.interactive('vt91-environment-rollback', f'{VH} rollback')
        check(status == 0, 'VT-91: quoted EnvironmentFile endpoint rolls back')
        guest.must_login('root', 'after custom startup option rollback')

    native_faults = ('wrapper', 'owner') + (('socket',) if ctx.ssh_mode == 'socket' else ())
    for fault in native_faults:
        label = 'native-' + fault
        with Guest(ctx, label, ctx.overlay(prepared, label + '.qcow2')) as guest:
            guest.ready()
            guest.phase('native-negative', fault, script='non22.sh')
            guest.must_login('root', 'after native rejection fixture cleanup')

    with Guest(ctx, 'pending-guards', ctx.overlay(prepared, 'pending-guards.qcow2')) as guest:
        guest.ready()
        guest.phase('m2-baseline', script='m2.sh')
        status, output = guest.interactive('vt94-apply', f'{VH} apply --confirm-timeout 60')
        check(status == 0 and APPLIED in output, 'VT-94: apply genuinely reached pending')
        for state in ('pending', 'ports-pending'):
            if state == 'ports-pending':
                status, output = guest.interactive('vt94-ports', f'{VH} ports --add 8443/tcp --confirm-timeout 60')
                check(status == 0 and PORTS_CHANGED in output, 'VT-94: ports genuinely reached pending')
            guest.phase('pending-before', state, script='non22.sh')
            guest.phase('drift', script='non22.sh')
            status, output = guest.command('vt94-' + state + '-drift', f'{VH} confirm')
            check(status == 1 and '[FAIL] confirm.endpoint' in output,
                  'VT-94: new root session reached the endpoint guard, before disarm')
            guest.phase('pending-same', state, 'drift', script='non22.sh')
            guest.phase('undrift', script='non22.sh')
            guest.phase('connection-wrong', script='non22.sh')
            guest.phase('pending-same', state, 'connection', script='non22.sh')
            guest.phase('connection-fault', 'on', script='non22.sh')
            status, output = guest.command('vt94-' + state + '-connection-unknown', f'{VH} confirm')
            guest.phase('connection-fault', 'off', script='non22.sh')
            check(status == 1 and '[PASS] confirm.endpoint' in output and '[FAIL] confirm.connection' in output,
                  'VT-94: unknown connection mapping reaches the connection guard after full endpoint success')
            guest.phase('pending-same', state, 'connection-unknown', script='non22.sh')
            for fault in ('partial', 'invalid', 'unknown', 'missing'):
                guest.phase('record-corrupt', fault, script='non22.sh')
                status, output = guest.command('vt98-' + state + '-' + fault, f'{VH} confirm')
                check(status == 1 and '[FAIL] confirm.endpoint' in output,
                      'VT-98: a pending new root session rejects an invalid record')
                guest.phase('record-unchanged', state, fault, script='non22.sh')
                guest.phase('record-restore', script='non22.sh')
                guest.phase('pending-same', state, fault, script='non22.sh')
            status, output = guest.command('vt94-' + state + '-normal', f'{VH} confirm')
            check(status == 0 and '已确认' in output, 'VT-94: the intact new session confirms')
        # Business port 22 is ordinary when P differs, and does not replace P.
        status, output = guest.interactive('vt95-business22', f'{VH} ports --add 22/tcp')
        check(status == 0 and PORTS_CHANGED in output, 'VT-95: explicitly declared business port 22 is allowed')
        status, _ = guest.command('vt95-business22-confirm', f'{VH} confirm')
        check(status == 0, 'VT-95: business port 22 change confirms')
        status, output = guest.interactive('vt95-business22-remove', f'{VH} ports --remove 22/tcp --remove 8443/tcp')
        check(status == 0 and PORTS_CHANGED in output, 'VT-95: remove business 22 while P stays protected')
        status, _ = guest.command('vt95-remove-confirm', f'{VH} confirm')
        check(status == 0, 'VT-95: business removal confirms')
        guest.phase('protected-remove', script='non22.sh')
        # Exercise applied-state entry guards with matching apply inputs, so an
        # unrelated input/status rejection cannot masquerade as endpoint coverage.
        startup_drift = 'activation' if ctx.ssh_mode == 'socket' else 'startup'
        for drift in ('port', 'address', startup_drift):
            guest.phase('drift', drift, script='non22.sh')
            guest.phase('readonly-before', drift, script='non22.sh')
            for command in ('verify', 'apply', 'ports --add 9443/tcp'):
                if command == 'verify':
                    status, output = guest.command('vt94-' + drift + '-verify', f'{VH} verify')
                else:
                    status, output = guest.interactive('vt94-' + drift + '-' + command.split()[0], f'{VH} {command}')
                target = 'ports.endpoint' if command.startswith('ports') else 'ssh.endpoint'
                check(status == 1 and '[FAIL] ' + target in output,
                      'VT-94: applied endpoint drift reaches the endpoint guard')
            guest.phase('readonly-same', drift, script='non22.sh')
            guest.phase('undrift', script='non22.sh')
            status, _ = guest.command('vt94-' + drift + '-restored', f'{VH} verify')
            check(status == 0, 'VT-94: repairing only the external fixture restores conformance')
        for fault in ('partial', 'invalid', 'unknown', 'missing'):
            guest.phase('record-corrupt', fault, script='non22.sh')
            for command in ('apply', 'ports --add 9443/tcp'):
                status, output = guest.interactive('vt98-applied-' + fault + '-' + command.split()[0], f'{VH} {command}')
                target = 'ports.endpoint' if command.startswith('ports') else 'ssh.endpoint'
                check(status == 1 and '[FAIL] ' + target in output,
                      'VT-98: malformed applied record rejects the actual endpoint operation')
                guest.phase('record-unchanged', 'applied', fault, command.split()[0], script='non22.sh')
            guest.phase('record-restore', script='non22.sh')
        guest.phase('record', script='non22.sh')
        guest.reboot()
        guest.phase('record', script='non22.sh')

    for port in (80, 443, 2096):
        label = f'role-port-{port}'
        with Guest(ctx, label, ctx.overlay(prepared, label + '.qcow2')) as guest:
            guest.ready()
            guest.phase('role-port', str(port), script='non22.sh')
            guest.must_login('root', 'after the isolated role-port fixture restored its SSH configuration')

    for kind in ('apply', 'ports'):
        for fault in ('unknown', 'mismatch'):
            label = f'restore-{kind}-{fault}'
            with Guest(ctx, label, ctx.overlay(prepared, label + '.qcow2')) as guest:
                guest.ready()
                guest.phase('m2-baseline', script='m2.sh')
                status, output = guest.interactive('vt93-apply', f'{VH} apply')
                check(status == 0 and APPLIED in output, 'VT-93: genuine pending apply before restore fault')
                if kind == 'ports':
                    status, _ = guest.command('vt93-confirm', f'{VH} confirm')
                    check(status == 0, 'VT-93: initial apply confirmed')
                    status, output = guest.interactive('vt93-ports', f'{VH} ports --add 8443/tcp')
                    check(status == 0 and PORTS_CHANGED in output, 'VT-93: genuine pending ports before restore fault')
                guest.phase('restore-fault', fault, script='non22.sh')
                guest.must_login('root', 'after the restore endpoint fault was reported')
                # No recurring test timer. The retained boot fallback can recover
                # after the external fault is removed, and runtime is checked later.
                guest.reboot()
                want = 'rolled-back' if kind == 'apply' else 'applied'
                check(guest.tool_status() == want, 'VT-93: retained boot fallback finishes recovery')
                guest.must_login('root', 'after boot fallback recovery')


    # One native no-pending failure: allow all prechecks, then make only the
    # post-restore socket read unknown after the managed fragment disappears.
    with Guest(ctx, 'manual-restore-unknown', ctx.overlay(prepared, 'manual-restore-unknown.qcow2')) as guest:
        guest.ready()
        guest.phase('m2-baseline', script='m2.sh')
        status, output = guest.interactive('vt93-manual-apply', f'{VH} apply')
        check(status == 0 and APPLIED in output, 'VT-93: manual fixture applies normally')
        status, _ = guest.command('vt93-manual-confirm', f'{VH} confirm')
        check(status == 0, 'VT-93: manual fixture has no pending state')
        guest.phase('manual-restore-fault', 'on', script='non22.sh')
        status, output = guest.interactive('vt93-manual-rollback', f'{VH} rollback')
        check(status == 1 and '[PASS] rollback.endpoint' in output and '[PASS] rollback.sshd' in output
              and '[FAIL] restore.endpoint' in output,
              'VT-93: real rollback fails only at the post-restore endpoint check')
        guest.phase('manual-restore-fault', 'check', script='non22.sh')
        guest.must_login('root', 'after a no-pending restore reports its endpoint read failure')


def legacy_upgrade(ctx, prepared):
    """VT-98: old pending is never a supported online upgrade state."""
    old = '/usr/local/bin/vps-hardening'
    with Guest(ctx, 'legacy-upgrade', ctx.overlay(prepared, 'legacy-upgrade.qcow2')) as guest:
        guest.ready()
        guest.phase('m2-baseline', script='m2.sh')
        status, output = guest.interactive('vt98-old-apply', f'{old} apply')
        check(status == 0 and APPLIED in output, 'VT-98: the actual old tool wrote pending')
        guest.phase('legacy-blocked', script='non22.sh')
        status, _ = guest.command('vt98-old-confirm', f'{old} confirm')
        check(status == 0, 'VT-98: old tool still confirms after refused upgrade')
        status, output = guest.interactive('vt98-old-ports', f'{old} ports --add 8443/tcp')
        check(status == 0 and PORTS_CHANGED in output, 'VT-98: actual old tool wrote ports-pending')
        guest.phase('legacy-blocked', script='non22.sh')
        status, _ = guest.command('vt98-old-ports-confirm', f'{old} confirm')
        check(status == 0, 'VT-98: old ports still confirms after refused upgrade')
        guest.phase('legacy-upgrade', script='non22.sh')
        guest.phase('readonly-before', 'legacy-repeat', script='non22.sh')
        status, output = guest.interactive('vt98-legacy-repeat', f'{old} apply --open 8443/tcp')
        check(status == 0 and '未做任何变更' in output and APPLY_PROMPT.decode() not in output,
              'VT-98: new tool checks a genuine legacy applied record without changing it')
        guest.phase('readonly-same', 'legacy-repeat', script='non22.sh')
        status, output = guest.interactive('vt98-legacy-update', f'{old} update-fail2ban; echo "update-rc=$?"')
        check('update-rc=0' in output and F2B_UPDATED in output,
              'VT-98: update-fail2ban on the recognized old record (requirements D84)')
        guest.phase('legacy-f2b-updated', script='non22.sh')
        status, output = guest.interactive('vt98-legacy-new-ports', f'{old} ports --add 9443/tcp')
        check(status == 0 and PORTS_CHANGED in output, 'VT-98: new tool changes business ports on old applied record')
        status, _ = guest.command('vt98-legacy-new-ports-confirm', f'{old} confirm')
        check(status == 0, 'VT-98: new session confirms new-tool ports on the legacy record')
        guest.phase('legacy-fields', script='non22.sh')
        status, _ = guest.interactive('vt98-new-rollback', f'{old} rollback')
        check(status == 0, 'VT-98: new tool can roll back a recognized old record')
        status, output = guest.interactive('vt98-new-apply', f'{old} apply')
        check(status == 0 and APPLIED in output, 'VT-98: fresh apply after rollback writes new record')
        status, _ = guest.command('vt98-new-confirm', f'{old} confirm')
        check(status == 0, 'VT-98: new record confirms')
        guest.phase('record', script='non22.sh')

    for recovery_kind in ('timeout', 'boot'):
        label = 'legacy-' + recovery_kind
        with Guest(ctx, label, ctx.overlay(prepared, label + '.qcow2')) as guest:
            guest.ready()
            guest.phase('m2-baseline', script='m2.sh')
            status, output = guest.interactive('vt98-old-apply', f'{old} apply --confirm-timeout 3')
            check(status == 0 and APPLIED in output, 'VT-98: actual old pending before upgrade refusal')
            guest.phase('legacy-blocked', script='non22.sh')
            if recovery_kind == 'boot':
                guest.reboot()
            else:
                guest.wait_status('rolled-back', 900)
            check(guest.tool_status() == 'rolled-back', 'VT-98: old recovery remains usable after refused upgrade')
            guest.must_login('root', 'after old-tool recovery')

    # VT-98 C: an isolated compatibility fixture, not a supported upgrade. The
    # actual old tool arms a pending change, the legacy-direct phase replaces
    # its files without the installer, and each recovery entry then runs the
    # new code on the old marker, record and snapshot.
    for entry in ('rollback', 'timeout', 'boot', 'ports-boot'):
        label = 'legacy-direct-' + entry
        with Guest(ctx, label, ctx.overlay(prepared, label + '.qcow2')) as guest:
            guest.ready()
            guest.phase('m2-baseline', script='m2.sh')
            timeout = ' --confirm-timeout 3' if entry == 'timeout' else ''
            status, output = guest.interactive('vt98c-old-apply', f'{old} apply{timeout}')
            check(status == 0 and APPLIED in output, 'VT-98 C: the actual old tool wrote pending')
            if entry == 'ports-boot':
                status, _ = guest.command('vt98c-old-confirm', f'{old} confirm')
                check(status == 0, 'VT-98 C: the actual old tool confirmed')
                status, output = guest.interactive('vt98c-old-ports', f'{old} ports --add 8443/tcp')
                check(status == 0 and PORTS_CHANGED in output, 'VT-98 C: the actual old tool wrote ports-pending')
            guest.phase('legacy-direct', script='non22.sh')
            if entry == 'rollback':
                status, output = guest.interactive('vt98c-new-rollback', f'{old} rollback')
                check(status == 0 and '[PASS] restore.endpoint' in output,
                      'VT-98 C: new code rolls back an old pending change')
            elif entry == 'timeout':
                guest.wait_status('rolled-back', 900)
            else:
                guest.reboot()
            guest.phase('legacy-direct-result', entry, script='non22.sh')
            if entry != 'ports-boot':
                guest.phase('m2-rolled-back', 'manual' if entry == 'rollback' else entry, script='m2.sh')
            guest.must_login('root', 'after the new code restored an old pending change')


def port_number(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError('port must be between 1 and 65535')
    return number


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--platform', choices=['debian12', 'debian13', 'ubuntu2404'], required=True)
    parser.add_argument('--arch', choices=['amd64', 'arm64'], required=True)
    parser.add_argument('--suite', choices=['matrix', 'recovery', 'negative', 'hardened', 'non22'], required=True)
    parser.add_argument('--ssh-port', type=port_number, default=22,
                        help='actual guest SSH port P; default 22 keeps the original regression')
    parser.add_argument('--runner-ssh-port', type=port_number, default=SSH_PORT,
                        help='runner forwarded SSH port E, independent of guest P')
    parser.add_argument('--ssh-mode', choices=['default', 'service', 'socket'], default='default',
                        help='default: Debian service / Ubuntu socket; explicit service or socket fixture')
    args = parser.parse_args()
    ctx = Context(args)
    image = ctx.timings.measure('image', ctx.image)
    ctx.seed()
    try:
        {'matrix': matrix, 'recovery': recovery, 'negative': negative, 'hardened': hardened,
         'non22': non22}[args.suite](ctx, image)
    finally:
        # Verification plan 6: the whole archive, of a failed run too, before the upload.
        ctx.leak_scan()
    (ctx.evidence / 'COMPLETED').write_text(f'PASS {args.suite} {args.platform} {args.arch} P={ctx.guest_ssh_port} E={ctx.runner_ssh_port}\n')
    print('PASS', args.suite, args.platform, args.arch, flush=True)


if __name__ == '__main__':
    main()
