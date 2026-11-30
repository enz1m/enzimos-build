#!/usr/bin/python
# SPDX-License-Identifier: MIT
"""Build the independent recovery root from installed package files."""
from collections import deque
from pathlib import Path
import os
import re
import shutil
import stat
import subprocess
import sys

DATA = Path('/usr/lib/enzimos/recovery-env')
ROOTS = (
    'base', 'linux', 'mkinitcpio', 'enzimos-greetd', 'sudo', 'pam', 'shadow',
    'networkmanager', 'iproute2', 'iputils', 'openssh', 'cifs-utils', 'cryptsetup', 'btrfs-progs',
    'dosfstools', 'exfatprogs', 'ntfs-3g', 'e2fsprogs', 'restic', 'mesa', 'vulkan-icd-loader',
    'noto-fonts', 'ttf-dejavu', 'fontconfig', 'linux-firmware-intel', 'linux-firmware-amdgpu',
    'linux-firmware-radeon', 'linux-firmware-realtek', 'linux-firmware-atheros',
    'linux-firmware-mediatek', 'linux-firmware-broadcom', 'linux-firmware-other',
    'intel-ucode', 'amd-ucode', 'enzimos-native-policy', 'enzimos-rust-packages',
    # Restore admission checks the full native policy runtime, including its update workers.
    'enzimos-rust-updates',
    'enzimos-rust-recovery-ui', 'xdg-desktop-portal-hyprland', 'tomlplusplus', 'libheif',
    'libjxl', 'gdk-pixbuf2', 'libei', 'xcb-util-errors', 'xcb-util-wm', 'hyprlang', 'hyprutils',
    'libdisplay-info', 'xorg-xwayland', 'xorg-xkbcomp', 'xkeyboard-config', 'lua',
    'libxcursor', 're2', 'muparser', 'libcanberra', 'libzip',
)
DESKTOP_PATHS = (
    'usr/bin/enzimos-recovery', 'usr/bin/enzimos-recovery-session',
    'usr/lib/enzimos-recovery-compositor', 'usr/share/enzimos-recovery',
    'usr/lib/sysusers.d/enzimos-recovery.conf', 'usr/lib/tmpfiles.d/enzimos-recovery.conf',
)
PUBLIC_CONFIG = (
    'etc/pam.d', 'etc/security', 'etc/nsswitch.conf', 'etc/fonts', 'etc/fonts/conf.d', 'etc/login.defs',
    'etc/shells', 'etc/pki', 'etc/ca-certificates',
    'etc/sudoers.d/enzimos-recovery-tools', 'etc/sudoers.d/enzimos-recovery-power',
)
TEMPLATE = {
    'greetd.toml': ('etc/greetd/config.toml', 0o644),
    'greetd.pam': ('etc/pam.d/greetd', 0o644),
    'mkinitcpio-recovery-env.conf': ('etc/mkinitcpio-recovery-env.conf', 0o644),
    'recovery-env-root.sh': ('usr/lib/enzimos-recovery-env/recovery-env-root.sh', 0o755),
    'recovery-env-prepare': ('usr/lib/enzimos-recovery-env/recovery-env-prepare', 0o755),
    'enzimos-recovery-env-root.service': ('usr/lib/systemd/system/enzimos-recovery-env-root.service', 0o644),
    'enzimos-recovery-env-prepare.service': ('usr/lib/systemd/system/enzimos-recovery-env-prepare.service', 0o644),
    'terminalrc': ('usr/lib/enzimos-recovery/terminalrc', 0o644),
}
UNITS = {
    'default.target': 'graphical.target',
    'display-manager.service': 'greetd.service',
    'graphical.target.wants/enzimos-recovery-env-prepare.service': 'enzimos-recovery-env-prepare.service',
    'multi-user.target.wants/NetworkManager.service': 'NetworkManager.service',
    'multi-user.target.wants/systemd-resolved.service': 'systemd-resolved.service',
}
MASK = (
    'plymouth-start.service', 'plymouth-quit.service', 'plymouth-quit-wait.service',
    'systemd-firstboot.service', 'getty@tty1.service', 'autovt@tty1.service',
    'systemd-ask-password-wall.service', 'systemd-ask-password-wall.path',
    'snapper-cleanup.timer', 'snapper-timeline.timer', 'fstrim.timer',
    'man-db.timer', 'archlinux-keyring-wkd-sync.timer', 'systemd-tmpfiles-clean.timer',
)


def fields(path):
    return {field.splitlines()[0]: field.splitlines()[1:]
            for field in path.read_text().split('\n\n') if field.strip()}


def bare(name):
    return re.split('[<>=]', name, maxsplit=1)[0]


def recovery_members():
    packages = {}
    provides = {}
    for entry in sorted(Path('/var/lib/pacman/local').iterdir()):
        if not (entry / 'desc').is_file():
            continue
        desc = fields(entry / 'desc')
        name, = desc['%NAME%']
        packages[name] = (entry, desc.get('%DEPENDS%', []))
        for alias in desc.get('%PROVIDES%', []):
            provides.setdefault(bare(alias), name)
    chosen = set()
    queue = deque(ROOTS)
    while queue:
        dependency = bare(queue.popleft())
        name = dependency if dependency in packages else provides[dependency]
        if name in chosen:
            continue
        chosen.add(name)
        entry, dependencies = packages[name]
        queue.extend(dependencies)
        for member in fields(entry/'files').get('%FILES%', []):
            path = Path(member)
            if not path.parts or '..' in path.parts or path.is_absolute():
                raise ValueError(f'invalid installed package path: {member}')
            if path.parts[0] == 'usr' or any(path == prefix or prefix in path.parents
                                             for prefix in map(Path, PUBLIC_CONFIG)):
                yield path


def copy_member(root, member):
    source, dest = Path('/') / member, root / member
    if not dest.parent.resolve().is_relative_to(root):
        raise ValueError(f'recovery package path crosses a symbolic link: {member}')
    owner = source.lstat()
    kind = owner.st_mode
    if stat.S_ISDIR(kind):
        dest.mkdir(parents=True, exist_ok=True)
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or dest.exists():
        return
    if not (stat.S_ISREG(kind) or stat.S_ISLNK(kind)):
        raise ValueError(f'unsupported recovery file type: {source}')
    shutil.copyfile(source, dest, follow_symlinks=False)
    os.chown(dest, owner.st_uid, owner.st_gid, follow_symlinks=False)
    shutil.copystat(source, dest, follow_symlinks=False)


def write(root, path, body, mode=0o644):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.unlink(missing_ok=True)
    dest.write_text(body)
    dest.chmod(mode)


def link(root, path, target):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.unlink(missing_ok=True)
    dest.symlink_to(target)


def run(*args):
    subprocess.run(args, check=True)


def build(root, output):
    root.mkdir(mode=0o755)
    for member in recovery_members():
        # Kernel-owned module links may be dangling until DKMS installs headers.
        if (Path('/') / member).exists() or (Path('/') / member).is_symlink():
            copy_member(root, member)
    for name in DESKTOP_PATHS:
        source = Path('/') / name
        copy_member(root, Path(name))
        if source.is_dir() and not source.is_symlink():
            for member in source.rglob('*'):
                copy_member(root, member.relative_to('/'))
    # Limit vendor enablement to the units in this kiosk's explicit configuration.
    for path in (root/'usr/lib/systemd/system').iterdir():
        if path.is_dir() and not path.is_symlink() and path.name.endswith(('.wants', '.requires')):
            for child in path.iterdir():
                if child.name.startswith('enzimos-'):
                    child.unlink()
    for name, (path, mode) in TEMPLATE.items():
        write(root, path, (DATA/name).read_text(), mode)
    for name, target in UNITS.items():
        link(root, f'etc/systemd/system/{name}', f'/usr/lib/systemd/system/{target}')
    for name in MASK:
        link(root, f'etc/systemd/system/{name}', '/dev/null')
    for name in ('bin', 'sbin', 'lib', 'lib64'):
        target = 'usr/bin' if name.endswith('bin') else 'usr/lib'
        link(root, name, target)
    for directory in ('dev', 'proc', 'sys', 'run', 'tmp', 'var/lib', 'boot', 'home'):
        (root / directory).mkdir(parents=True, exist_ok=True)
    write(root, 'etc/passwd', 'root:x:0:0:root:/root:/usr/bin/bash\n')
    write(root, 'etc/group', 'root:x:0:\nwheel:x:998:\n')
    write(root, 'etc/shadow', 'root:!*:1::::::\n', 0o600)
    write(root, 'etc/gshadow', 'root:!*::\nwheel:!*::\n', 0o600)
    write(root, 'etc/environment', '')
    write(root, 'etc/sudoers',
          '%wheel ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n', 0o440)
    write(root, 'etc/sudoers.d/enzimos-recovery-backup',
          'enzimos-recovery ALL=(root) NOPASSWD: /usr/lib/enzimos-recovery/enzimos-recovery-backup\n',
          0o440)
    write(root, 'etc/os-release', (root/'usr/share/enzimos/os-release').read_text())
    write(root, 'etc/hostname', 'enzimos-recovery\n')
    write(root, 'etc/locale.conf', 'LANG=C.UTF-8\n')
    write(root, 'etc/machine-id', '')
    write(root, 'etc/enzimos-recovery-env', 'enzimOS recovery environment\n')
    link(root, 'etc/resolv.conf', '/run/systemd/resolve/stub-resolv.conf')
    run('systemd-sysusers', '--root', root)
    run('systemd-hwdb', '--root', root, '--usr', 'update')
    compositor = '/usr/lib/enzimos-recovery-compositor'
    linked = subprocess.check_output(
        ['chroot', root, '/usr/bin/env', 'LC_ALL=C', f'LD_LIBRARY_PATH={compositor}/prefix/lib',
         '/usr/bin/ldd', f'{compositor}/hyprland-current-build/enz-hyprland',
         '/usr/bin/enzimos-recovery'], text=True)
    missing = [line.strip() for line in linked.splitlines() if '=> not found' in line]
    if missing:
        raise ValueError(f'missing recovery runtime dependencies: {", ".join(missing)}')
    kernels = [path for path in (root/'usr/lib/modules').iterdir()
               if (path/'pkgbase').is_file() and (path/'pkgbase').read_text().strip() == 'linux']
    kernel, = kernels
    shutil.copy2(kernel/'vmlinuz', output/'vmlinuz')
    run('depmod', '-b', root, kernel.name)
    run('mount', '--bind', '/dev', root/'dev')
    try:
        run('mount', '--bind', '/proc', root/'proc')
        run('chroot', root, 'mkinitcpio', '-k', kernel.name, '-c', '/etc/mkinitcpio-recovery-env.conf',
            '-g', '/boot/initrd.img')
        (root/'boot/initrd.img').rename(output/'initrd.img')
    finally:
        if os.path.ismount(root/'proc'):
            run('umount', root/'proc')
        run('umount', root/'dev')
    squash = ('-noappend', '-comp', 'zstd', '-b', '1M', '-processors', '4', '-mem', '384M', '-no-progress')
    run('mksquashfs', root/'usr', output/'usr.sfs', *squash)
    run('mksquashfs', root, output/'base.sfs', *squash, '-e', 'usr')


if __name__ == '__main__':
    build(Path(sys.argv[1]), Path(sys.argv[2]))
