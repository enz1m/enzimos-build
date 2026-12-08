# SPDX-License-Identifier: MIT
"""Build owner-signed or shim/MOK UEFI media with authenticated UKIs."""

import os
import re
from pathlib import Path
import shutil
import subprocess

from build_initrd_lab import builder_argv, run_command
from contract import Invalid, digest

ENROLLMENT_CERTIFICATE = 'ENROLL_THIS_KEY.cer'

SHIM_INPUTS = {
    'shimx64.efi.signed': '637d7916c0b0b9cb505612f39e8c47b47894957f15a1e711b22a2ae5bbec286d',
    'mmx64.efi.signed': '3480a42892865d356a15759cb2271bfeb009d5687c153896d3983c354cd2d949',
    'shim-signed.copyright': '9a121b9d67f67de8465483f83614f80d20b24b25eb261eda5b142e54f53a2f82',
    'shim-helpers-amd64-signed.copyright': '1b38f6e9adeb00371bdea13c9120528132b75ad2bb98dff3e9f6f685f94efaf8',
}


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


def build_uki(root, artifacts, out, profiles, signed_command):
    ukify = '/usr/lib/systemd/ukify'
    run_command(builder_argv(root, artifacts, [ukify, '--version']), out, 'media-ukify-version')
    version = (out / 'media-ukify-version.stdout').read_text().strip()
    major = re.match(r'ukify (\d+)\b', version)
    if not major or int(major[1]) < 257:
        raise Invalid(f'systemd 257 or later required for media UKI profiles: {version}')

    ukify_build = [ukify, 'build', '--config=/dev/null']

    def profile_options(name, title, options):
        return ['--profile', f'ID={name}\nTITLE="{title}"\n', '--cmdline', options + ' lockdown=integrity']

    install, *additional = profiles
    join = []
    for name, title, options in additional:
        target = f'/tmp/artifacts/{name}.efi'
        command = [*ukify_build, *profile_options(name, title, options), '--output', target]
        run_command(builder_argv(root, artifacts, command), out, f'media-profile-{name}')
        join.extend(['--join-profile', target])

    target = '/tmp/artifacts/efi-tree/EFI/Linux/enzimos.efi'
    signed_command([
        *ukify_build, *profile_options(*install), *join, '--linux', '/tmp/artifacts/kernel',
        '--initrd', '/tmp/artifacts/live.img', '--os-release', '@/etc/os-release',
        '--secureboot-private-key', '/run/owner.key', '--secureboot-certificate', '/run/owner.crt',
        '--output', target,
    ], 'sign-media-uki')
    signed_command(['sbverify', '--cert', '/run/owner.crt', target], 'verify-media-uki')
    return version


def pack_efi_image(tree, image):
    payload_bytes = sum(path.stat().st_size for path in tree.rglob('*') if path.is_file())
    mib = 1024**2
    # Allow room for both FATs and cluster rounding, with enough clusters for FAT32.
    size = max(64 * mib, ((payload_bytes + mib - 1) // mib + 8) * mib)
    with image.open('wb') as stream:
        stream.truncate(size)
    subprocess.run(['mformat', '-i', str(image), '-v', 'ENZIMOS_EFI', '-F', '::'],
                   check=True, timeout=60)
    # MokManager lists files in directory order, so the certificate is copied first
    # and appears at the top of the enrollment browser.
    entries = sorted(tree.iterdir(), key=lambda path: (path.name != ENROLLMENT_CERTIFICATE, path.name))
    subprocess.run(['mcopy', '-s', '-i', str(image), *map(str, entries), '::/'],
                   check=True, timeout=180)


def prepare(root, stage, out, kernel, initrd, profiles, key, certificate, shim_directory=None):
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
    os.link(kernel, artifacts / 'kernel')
    os.link(initrd, artifacts / 'live.img')

    def signed_command(args, label):
        argv = builder_argv(root, artifacts, args)
        position = argv.index('--')
        argv[position:position] = ['--ro-bind', str(key), '/run/owner.key',
                                   '--ro-bind', str(public), '/run/owner.crt']
        run_command(argv, out, label, 600)

    tree = artifacts / 'efi-tree'
    boot = tree / 'EFI/BOOT'
    uki = tree / 'EFI/Linux'
    loader_config = tree / 'loader'
    for directory in (boot, uki, loader_config):
        directory.mkdir(parents=True)
    (loader_config / 'loader.conf').write_text(
        'default enzimos.efi\ntimeout menu-hidden\neditor no\nauto-entries no\nauto-firmware no\n')
    version = build_uki(root, artifacts, out, profiles, signed_command)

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
                        '-out', str(tree / ENROLLMENT_CERTIFICATE)], check=True, timeout=60)

    image = stage / 'boot/limine/limine-uefi-cd.bin'
    pack_efi_image(tree, image)
    for path in sorted(tree.rglob('*')):
        if path.is_file():
            destination = stage / path.relative_to(tree)
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.link(path, destination)
    return {
        'loader_sha256': digest(boot / loader),
        'uki_sha256': digest(uki / 'enzimos.efi'),
        'profiles': [name for name, _, _ in profiles],
        'efi_image_bytes': image.stat().st_size,
        'ukify_version': version,
    }
