# SPDX-License-Identifier: MIT
"""Assemble the shared live and installed root with a signed pacman transaction."""

from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

from contract import Invalid, digest

NVIDIA = frozenset({'nvidia-open', 'nvidia-open-lts', 'nvidia-utils', 'linux-firmware-nvidia',
                    'egl-wayland', 'egl-wayland2', 'egl-x11', 'egl-gbm', 'eglexternalplatform'})
OMIT = frozenset({'lib32-nvidia-utils', 'fcitx5-chinese-addons'})
FIRMWARE = {
    'linux-firmware-amd', 'linux-firmware-amdgpu', 'linux-firmware-atheros',
    'linux-firmware-broadcom', 'linux-firmware-cirrus', 'linux-firmware-intel',
    'linux-firmware-mediatek', 'linux-firmware-other', 'linux-firmware-radeon',
    'linux-firmware-realtek', 'linux-firmware-ti',
}
BUILD_HOOKS = (
    '60-mkinitcpio-remove.hook', '90-mkinitcpio-install.hook',
    '88-enzimos-retain-package-config.hook', '90-enzimos-authority.hook', '90-enzimos-remote-firewall.hook', '90-enzimos-recovery-env.hook',
    '90-systemd-modules-load.hook', '95-snap-pac-post.hook',
)


def partition(records):
    base, extra = {}, {}
    for record in records:
        name = record['name']
        if name in OMIT or name == 'linux-firmware':
            raise Invalid(f'unexpected package in shared image plan: {name}')
        group = extra if name in NVIDIA or record.get('surface_touch_only') else base
        group[name] = record
    if not {'linux', 'linux-lts', 'pacman', 'fcitx5', 'noto-fonts-cjk'} <= base.keys():
        raise Invalid('shared system image lacks required kernel, package manager or input support')
    if NVIDIA != NVIDIA.intersection(extra):
        raise Invalid('incomplete NVIDIA media pool')
    return base, extra


def nvidia_devices(archive):
    text = subprocess.check_output(['bsdtar', '-qxOf', archive,
                                    'usr/share/doc/nvidia/html/supportedchips.html'], text=True)
    current = re.search(r'<h3>Current NVIDIA GPUs</h3>.*?<tbody>(.*?)</tbody>', text, re.S)
    if not current:
        raise Invalid('NVIDIA supported device table missing from signed package')
    devices = sorted({m.lower() for m in re.findall(r'<tr id="devid([0-9A-F]{4})["_]', current[1])})
    if not devices:
        raise Invalid('NVIDIA supported device table is empty')
    return ''.join(device + '\n' for device in devices)


def build(work, components, *, repo_key, repo_fingerprint, arch, cohort, verification, fast=False):
    """Run in the privileged, isolated Arch build root."""
    root = work / 'root'
    root.mkdir(mode=0o755, parents=True)
    paths = []
    expected = {}
    for record in arch.values():
        filename = record['url'].rsplit('/', 1)[-1]
        path = cohort / 'packages' / filename
        if digest(path) != record['sha256_from_metadata']:
            raise Invalid(f'Arch package changed after verification: {filename}')
        paths.append(path)
        expected[record['name']] = record['version']
    for name, record in sorted(components.items()):
        path = Path(record['path'])
        if digest(path) != record['sha256']:
            raise Invalid(f'enzimOS package changed after verification: {path.name}')
        paths.append(path)
        expected[record.get('name', name)] = record['version']
    archives = {f"{name}-{version}": path for (name, version), path in zip(expected.items(), paths, strict=True)}
    paths.sort(key=lambda path: not path.name.startswith('pacman-'))
    config = work / 'pacman.conf'
    config.write_text('[options]\nArchitecture = x86_64\nSigLevel = Required TrustedOnly\n'
                      'LocalFileSigLevel = Required TrustedOnly\nDisableSandbox\n')
    (root / 'etc/tmpfiles.d').mkdir(parents=True)
    (root / 'etc/tmpfiles.d/portables.conf').write_text('d /var/lib/portables 0700 root root -\n')
    (root / 'etc/tmpfiles.d/systemd-nspawn.conf').write_text(
        'd /var/lib/machines 0700 root root -\nR! /var/lib/machines/.#*\nR! /.#machine.*\n')
    (root / 'var/lib/pacman').mkdir(parents=True)
    for name in ('dev', 'proc', 'sys', 'run'):
        (root / name).mkdir(exist_ok=True)
    hooks = work / 'hooks'
    hooks.mkdir()
    for name in BUILD_HOOKS:
        (hooks / name).symlink_to('/dev/null')
    with tempfile.TemporaryDirectory(prefix='image-gpg-', dir=work) as temporary:
        gpg = Path(temporary)
        (gpg / 'gpg.conf').write_text('trust-model direct\nno-auto-key-retrieve\n')
        shutil.copyfile(verification / 'public/pubring.gpg', gpg / 'pubring.gpg')
        subprocess.run(['gpg', '--homedir', gpg, '--batch', '--import', repo_key], check=True)
        subprocess.run(['gpg', '--homedir', gpg, '--batch', '--import-ownertrust'],
                       input=(verification / 'approved.trust').read_bytes(), check=True)
        subprocess.run(['gpg', '--homedir', gpg, '--batch', '--import-ownertrust'],
                       input=f'{repo_fingerprint}:5:\n'.encode(), check=True)
        args = ['pacman', '--root', root, '--config', config, '--hookdir', hooks, '--gpgdir', gpg,
                '--noconfirm', '-U', '--', *paths]
        with (work / 'pacman.log').open('w') as log:
            # Bind only devices and proc for package hooks. This namespace dies with the transaction.
            result = subprocess.run(
                ['unshare', '--mount', '--propagation', 'private', 'bash', '-euc',
                 'root=$1; shift; mount --bind /dev "$root/dev"; mount --bind /proc "$root/proc"; exec "$@"',
                 'install-image', root, *args],
                stdout=log, stderr=subprocess.STDOUT)
        subprocess.run(['gpgconf', '--homedir', gpg, '--kill', 'all'], check=True)
    if result.returncode or any(marker in (work / 'pacman.log').read_text()
                                for marker in ('error:', 'ERROR:')):
        raise Invalid(f'package transaction failed: {work / "pacman.log"}')
    apply_package_defaults(work / 'root')
    require_certificates(work / 'root')
    seal(work, expected, archives, fast=fast)


def apply_package_defaults(root):
    # The image transaction masks the package-config hook, so apply its
    # defaults here, as upgrades get them from the hook.
    script = root / 'usr/share/libalpm/scripts/enzimos-retain-package-config'
    if not script.is_file() or script.is_symlink():
        raise Invalid('missing package defaults script')
    steps = runpy.run_path(str(script), run_name='enzimos_image')
    for name in ('apply_mdns_default', 'apply_sane_default'):
        if not callable(steps.get(name)):
            raise Invalid(f'missing package default: {name}')
        steps[name](root)


def require_certificates(root):
    bundle = root / 'etc/ca-certificates/extracted/tls-ca-bundle.pem'
    if not bundle.is_file() or b'BEGIN CERTIFICATE' not in bundle.read_bytes():
        raise Invalid('shared image has no trusted certificates')


def seal(work, expected, archives, *, fast=False):
    root = work / 'root'
    config = work / 'pacman.conf'
    # The chroot transaction covers /proc with a mount while merging filesystem.
    for directory in ('proc', 'sys'):
        (root / directory).chmod(0o555)
    installed = subprocess.check_output(['pacman', '--root', root, '--config', config, '-Q'], text=True)
    if dict(row.split(' ', 1) for row in installed.splitlines()) != expected:
        raise Invalid('shared root package database differs from the verified package plan')
    with (work / 'pacman-file-check.log').open('w') as log:
        subprocess.run(['pacman', '--root', root, '--config', config, '-Qk'],
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    for path in ('etc/machine-id', 'var/lib/dbus/machine-id', 'var/lib/systemd/random-seed',
                 'var/log/pacman.log', 'var/cache/ldconfig/aux-cache'):
        target = root / path
        if target.is_symlink() and path == 'var/lib/dbus/machine-id':
            continue
        target.unlink(missing_ok=True)
    (root / 'etc/machine-id').touch(mode=0o444)
    for path in ('etc/pacman.d/gnupg', 'var/lib/enzimos-control', 'home', 'root'):
        if any(member.is_symlink() or not member.is_dir() for member in (root / path).rglob('*')):
            raise Invalid(f'shared image contains unexpected state under /{path}')
    if {file.name for file in (root / 'boot').iterdir()} != {'amd-ucode.img', 'intel-ucode.img'}:
        raise Invalid('shared image /boot must contain the two packaged microcode files')
    # The image transaction masks mkinitcpio. Its presets still belong in the
    # root so the installer can build the configured initramfs on the target ESP.
    preset = (root / 'usr/share/mkinitcpio/hook.preset').read_text()
    if '%PKGBASE%' not in preset:
        raise Invalid('mkinitcpio package preset template lacks a kernel placeholder')
    for package in ('linux', 'linux-lts'):
        destination = root / 'etc/mkinitcpio.d' / f'{package}.preset'
        destination.write_text(preset.replace('%PKGBASE%', package))
        destination.chmod(0o644)
    (work / 'installed-bytes').write_text(subprocess.check_output(
        ['du', '--apparent-size', '-sxB1', root], text=True).split()[0])
    (work / 'packages.txt').write_text(''.join(f'{name} {version}\n' for name, version in sorted(expected.items())))
    with (work / 'squashfs.log').open('w') as log:
        subprocess.run(['mksquashfs', root, work / 'live.sfs', '-noappend', '-comp', 'zstd',
                        '-Xcompression-level', '3' if fast else '15', '-b', '1M', '-processors', '8', '-mem', '512M'],
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    from image_integrity import verify_seal
    verify_seal(work, expected, archives)
