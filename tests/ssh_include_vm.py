#!/usr/bin/env python3
"""One disposable Debian 13 guest, reusing the repository VM transport."""
import argparse
import subprocess
import tarfile

from vm import Context, Guest, ROOT, check


def main():
    args = argparse.Namespace(platform='debian13', arch='amd64', ssh_port=22,
                              runner_ssh_port=2222, ssh_mode='service')
    ctx = Context(args)
    image = ctx.timings.measure('image', ctx.image)
    ctx.seed()
    bundle = ctx.bundle(with_xui=False)
    with tarfile.open(bundle, 'a') as archive:
        archive.add(ROOT / 'docs/troubleshooting.md', arcname='docs/troubleshooting.md')
    try:
        with Guest(ctx, 'ssh-include', ctx.overlay(image, 'include.qcow2')) as guest:
            guest.ready()
            guest.upload(bundle)
            guest.phase('prepare')
            rc, _ = guest.command('documented-command',
                                  'python3 /opt/vh-bundle/tests/guest/ssh_include.py', timeout=600)
            check(rc == 0, 'documented command scenarios passed')
            guest.must_login('root', 'after fixture restoration (no sshd reload)')
    finally:
        ctx.leak_scan()
    (ctx.evidence / 'source-commit.txt').write_text(subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True))
    (ctx.evidence / 'COMPLETED').write_text('PASS Debian 13 real OpenSSH and real preflight\n')


if __name__ == '__main__':
    main()
