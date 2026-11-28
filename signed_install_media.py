# SPDX-License-Identifier: MIT
"""Build owner-signed or shim/MOK UEFI media with authenticated UKIs."""

import os
from pathlib import Path
import shutil
import subprocess

from build_initrd_lab import builder_argv, run_command
from contract import Invalid, digest

SHIM_INPUTS = {
    'shimx64.efi.signed': '637d7916c0b0b9cb505612f39e8c47b47894957f15a1e711b22a2ae5bbec286d',
    'mmx64.efi.signed': '3480a42892865d356a15759cb2271bfeb009d5687c153896d3983c354cd2d949',
    'shim-signed.copyright': '9a121b9d67f67de8465483f83614f80d20b24b25eb261eda5b142e54f53a2f82',
    'shim-helpers-amd64-signed.copyright': '1b38f6e9adeb00371bdea13c9120528132b75ad2bb98dff3e9f6f685f94efaf8',
}

LIVE_OPTIONS = (
    'rd.systemd.gpt_auto=no quiet splash plymouth.ignore-serial-consoles loglevel=2 '
    'rd.systemd.show_status=false systemd.show_status=false rd.systemd.wants=enzimos-live-root.service '
    'systemd.firstboot=no console=tty0 console=ttyS0,115200 systemd.log_color=no panic=10 lockdown=integrity'
)
RESCUE_OPTIONS = (
    'enzimos.installer-rescue=1 rdinit=/usr/lib/enzimos-native/enzimos-media-rescue-init '
    'loglevel=2 console=tty0 console=ttyS0,115200 panic=10 lockdown=integrity'
)


def checked_shim(directory):
    directory = Path(directory).resolve(strict=True)
    for filename, sha256 in SHIM_INPUTS.items():
        path = directory / filename
        if path.is_symlink() or not path.is_file() or digest(path) != sha256:
            raise Invalid(f'reviewed Debian shim input required: {filename}')
    return directory


def stage_inputs(stage, certificate, shim_directory):
    media = stage / 'enzimos'
    public = media / 'owner-certificate.pem'
    shutil.copyfile(certificate, public)
    result = {
        'mode': 'shim-mok-uki' if shim_directory else 'owner-signed-uki',
        'certificate_sha256': digest(public),
        'live_system_sha256': digest(media / 'live.sfs'),
        'factory_firmware_trusted': False,
        'private_key_included': False,
    }
    if shim_directory:
        shim_directory = checked_shim(shim_directory)
        for filename in SHIM_INPUTS:
            shutil.copyfile(shim_directory / filename, media / filename)
        result['shim_sha256'] = SHIM_INPUTS['shimx64.efi.signed']
        result['mok_manager_sha256'] = SHIM_INPUTS['mmx64.efi.signed']
    return result


def build_live_initrd(root, stage, artifacts, out):
    script = root / 'usr/lib/enzimos-live/live-root.sh'
    text = script.read_text()
    needle = 'mount -t squashfs '
    if text.count(needle) != 1:
        raise Invalid('live root mount contract changed')
    media = stage / 'enzimos'
    check = f'''printf '%s  %s\\n' \\
    '{digest(media / "SHA256SUMS")}' "$base/media/enzimos/SHA256SUMS" \\
    '{digest(media / "live.sfs")}' "$base/media/enzimos/live.sfs" | sha256sum --check --status || {{
    echo 'enzimOS: signed installation media digest mismatch' >&2
    exit 1
}}
'''
    script.write_text(text.replace(needle, check + needle))
    config = root / 'etc/mkinitcpio-live-signed.conf'
    config.write_text((root / 'etc/mkinitcpio-live.conf').read_text()
                      .replace('BINARIES=(', 'BINARIES=(/usr/bin/sha256sum ', 1))
    modules = [path for path in (root / 'usr/lib/modules').iterdir()
               if (path / 'pkgbase').is_file() and (path / 'pkgbase').read_text().strip() == 'linux']
    if len(modules) != 1:
        raise Invalid('exact signed media kernel required')
    run_command(builder_argv(root, artifacts, [
        'mkinitcpio', '-k', modules[0].name, '-c', '/etc/mkinitcpio-live-signed.conf',
        '-g', '/tmp/artifacts/live.img',
    ]), out, 'signed-live-initrd', 600)


def prepare(root, stage, out, kernel, rescue_initrd, key, certificate, shim_directory=None):
    key = Path(key).resolve(strict=True)
    certificate = Path(certificate).resolve(strict=True)
    for path in (key, certificate):
        if not path.is_file() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
            raise Invalid('owned signing input required')
    if key.stat().st_mode & 0o077:
        raise Invalid('private signing key permissions required')
    public = stage / 'enzimos/owner-certificate.pem'
    if digest(public) != digest(certificate):
        raise Invalid('media certificate changed during assembly')
    if shim_directory:
        shim_directory = checked_shim(shim_directory)

    artifacts = out / 'signed-media'
    artifacts.mkdir()
    build_live_initrd(root, stage, artifacts, out)
    shutil.copyfile(kernel, artifacts / 'kernel')
    shutil.copyfile(rescue_initrd, artifacts / 'rescue.img')

    def signed_command(args, label):
        argv = builder_argv(root, artifacts, args)
        position = argv.index('--')
        argv[position:position] = ['--ro-bind', str(key), '/run/owner.key',
                                   '--ro-bind', str(public), '/run/owner.crt']
        run_command(argv, out, label, 600)

    tree = artifacts / 'efi-tree'
    boot = tree / 'EFI/BOOT'
    uki = tree / 'EFI/enzimos'
    entries = tree / 'loader/entries'
    for directory in (boot, uki, entries):
        directory.mkdir(parents=True)
    (entries.parent / 'loader.conf').write_text(
        'default install.conf\ntimeout 5\neditor no\nauto-entries no\nauto-firmware no\n')
    images = {}
    for name, title, initrd, options in (
        ('install', 'Install enzimOS', 'live.img', LIVE_OPTIONS),
        ('text', 'Install enzimOS (text)', 'live.img', LIVE_OPTIONS + ' enzimos.text'),
        ('rescue', 'Rescue an existing enzimOS installation', 'rescue.img', RESCUE_OPTIONS),
    ):
        (artifacts / f'{name}.cmdline').write_text(options + '\n')
        target = f'/tmp/artifacts/efi-tree/EFI/enzimos/{name}.efi'
        signed_command([
            '/usr/lib/systemd/ukify', 'build', '--linux', '/tmp/artifacts/kernel',
            '--initrd', '/tmp/artifacts/' + initrd, '--cmdline', f'@/tmp/artifacts/{name}.cmdline',
            '--os-release', '@/etc/os-release', '--secureboot-private-key', '/run/owner.key',
            '--secureboot-certificate', '/run/owner.crt', '--output', target,
        ], f'signed-media-{name}')
        signed_command(['sbverify', '--cert', '/run/owner.crt', target], f'verify-signed-media-{name}')
        images[name] = digest(uki / f'{name}.efi')
        (entries / f'{name}.conf').write_text(f'title {title}\nuki /EFI/enzimos/{name}.efi\n')

    # Debian shim's compiled second-stage filename is grubx64.efi.
    loader = 'grubx64.efi' if shim_directory else 'BOOTX64.EFI'
    target = f'/tmp/artifacts/efi-tree/EFI/BOOT/{loader}'
    signed_command([
        'sbsign', '--key', '/run/owner.key', '--cert', '/run/owner.crt', '--output', target,
        '/usr/lib/systemd/boot/efi/systemd-bootx64.efi',
    ], 'sign-media-loader')
    signed_command(['sbverify', '--cert', '/run/owner.crt', target], 'verify-media-loader')
    if shim_directory:
        shutil.copyfile(shim_directory / 'shimx64.efi.signed', boot / 'BOOTX64.EFI')
        shutil.copyfile(shim_directory / 'mmx64.efi.signed', boot / 'mmx64.efi')
        subprocess.run(['openssl', 'x509', '-in', str(public), '-outform', 'DER',
                        '-out', str(tree / 'enzimOS.cer')], check=True, timeout=60)

    image = stage / 'boot/limine/limine-uefi-cd.bin'
    with image.open('wb') as stream:
        stream.truncate(512 * 1024**2)
    subprocess.run(['mformat', '-i', str(image), '-v', 'ENZIMOS_EFI', '-F', '::'],
                   check=True, timeout=60)
    subprocess.run(['mcopy', '-s', '-i', str(image), *map(str, sorted(tree.iterdir())), '::/'],
                   check=True, timeout=180)
    for member in tree.iterdir():
        destination = stage / member.name
        if member.is_dir():
            shutil.copytree(member, destination, dirs_exist_ok=True)
        else:
            shutil.copyfile(member, destination)
    return {'loader_sha256': digest(boot / loader), 'images': images}
