#!/usr/bin/python
# SPDX-License-Identifier: MIT
"""Build the independent recovery root from installed package files."""
from collections import deque
from hashlib import file_digest, sha256
from pathlib import Path
import json
import os
import re
import runpy
import shutil
import stat
import subprocess
import sys

TREE = runpy.run_path(str(Path(__file__).with_name('package_tree.py')))
DATA = Path('/usr/lib/enzimos/recovery-env')
ROOTS = (
    'base', 'linux', 'mkinitcpio', 'plymouth', 'greetd-enzimos', 'sudo', 'pam', 'shadow',
    'networkmanager', 'iproute2', 'iputils', 'openssh', 'cifs-utils', 'cryptsetup', 'btrfs-progs',
    'dosfstools', 'exfatprogs', 'ntfs-3g', 'e2fsprogs', 'restic', 'mesa', 'vulkan-icd-loader',
    'noto-fonts', 'noto-fonts-cjk', 'ttf-dejavu', 'fontconfig', 'linux-firmware-intel', 'linux-firmware-amdgpu',
    'linux-firmware-radeon', 'linux-firmware-realtek', 'linux-firmware-atheros',
    'linux-firmware-mediatek', 'linux-firmware-broadcom', 'linux-firmware-other',
    'intel-ucode', 'amd-ucode', 'enzimos-native-policy', 'enzimos-native-runtime',
    # Restore admission checks the full native policy runtime, including its update workers.
    'enzimos-updates-runtime',
    'enzimos-recovery-tools', 'xdg-desktop-portal-hyprland', 'tomlplusplus', 'libheif',
    'libjxl', 'gdk-pixbuf2', 'libei', 'xcb-util-errors', 'xcb-util-wm', 'hyprlang', 'hyprutils',
    'libdisplay-info', 'xorg-xwayland', 'xorg-xkbcomp', 'xkeyboard-config', 'lua',
    'libxcursor', 're2', 'muparser', 'libcanberra', 'libzip',
)
OPTIONAL_ROOTS = ('noto-fonts-extra',)
DESKTOP_PATHS = (
    'usr/bin/enzimos-recovery', 'usr/bin/enzimos-recovery-session',
    'usr/lib/enzimos-recovery-compositor', 'usr/share/enzimos-recovery',
    'usr/share/plymouth/themes/enzimos', 'etc/plymouth/plymouthd.conf',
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
    '64-enzimos-cjk.conf': ('etc/fonts/conf.d/64-enzimos-cjk.conf', 0o644),
}
UNITS = {
    'default.target': 'graphical.target',
    'display-manager.service': 'greetd.service',
    'graphical.target.wants/enzimos-recovery-env-prepare.service': 'enzimos-recovery-env-prepare.service',
    'multi-user.target.wants/NetworkManager.service': 'NetworkManager.service',
    'multi-user.target.wants/systemd-resolved.service': 'systemd-resolved.service',
}
MASK = (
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


def recovery_packages(database=Path("/var/lib/pacman/local")):
    packages = {}
    provides = {}
    for entry in sorted(database.iterdir()):
        if not (entry / 'desc').is_file():
            continue
        desc = fields(entry / 'desc')
        name, = desc['%NAME%']
        if name in packages:
            raise ValueError(f'duplicate installed package {name}')
        packages[name] = (entry, desc.get('%DEPENDS%', []))
        # Sonames lose their architecture in bare(); recovery is 64-bit only.
        for alias in () if name.startswith('lib32-') else desc.get('%PROVIDES%', []):
            provides.setdefault(bare(alias), name)
    chosen = set()
    queue = deque(ROOTS)
    for optional in OPTIONAL_ROOTS:
        if optional in packages or optional in provides:
            queue.append(optional)
    while queue:
        dependency = bare(queue.popleft())
        name = dependency if dependency in packages else provides[dependency]
        # Packaged greetd depends on the desktop greeter. Recovery launches
        # its own kiosk from the explicitly staged desktop paths below.
        if name == 'enzimos-desktop-runtime' or name in chosen:
            continue
        chosen.add(name)
        entry, dependencies = packages[name]
        queue.extend(dependencies)
        yield entry


DESKTOP_ROOTS = tuple(map(Path, DESKTOP_PATHS))
CONFIG_ROOTS = tuple(map(Path, PUBLIC_CONFIG))


def selected(member, desktop):
    if any(member == path or path in member.parents for path in DESKTOP_ROOTS):
        return True
    if desktop:
        return False
    # The recovery screen uses only the sans CJK faces.
    if member.match('usr/share/fonts/noto-cjk/NotoSerifCJK-*'):
        return False
    # The kiosk generates its own accounts, state, boot tree and service configuration.
    return member in (Path('etc'), Path('etc/sudoers.d')) or (
        member.parts[0] == 'usr' and kiosk_member(member)) or any(
        member == path or path in member.parents for path in CONFIG_ROOTS)


def recovery_members(packages, desktop):
    members = {}
    for entry in [*packages, desktop]:
        files = fields(entry/'files').get('%FILES%', [])
        records = set()
        for member, record in TREE['inventory'](entry):
            directory = record[b'type'] == b'dir'
            records.add(str(member) + ('/' if directory else ''))
            if not selected(member, entry == desktop):
                continue
            if member in members and (not directory or members[member][b'type'] != b'dir'):
                raise ValueError(f'duplicate recovery member: {member}')
            members[member] = record
        if records != set(files) or len(records) != len(files):
            raise ValueError(f'incomplete package records in {entry}')
    for path in (*DESKTOP_PATHS, 'usr/bin/restic', 'usr/lib/enzimos-recovery/enzimos-recovery-backup'):
        if Path(path) not in members:
            raise ValueError(f'missing recovery package record: {path}')
    return members


def copy_member(root, member, record, links, system=Path('/')):
    source, dest = system/member, root/member
    if not dest.parent.resolve().is_relative_to(root):
        raise ValueError(f'recovery package path crosses a symbolic link: {member}')
    owner = source.lstat()
    kind = owner.st_mode
    if member.parts[0] == 'usr':
        TREE['check'](source, member, record)
    elif not {b'dir': stat.S_ISDIR, b'file': stat.S_ISREG, b'link': stat.S_ISLNK}[record[b'type']](kind):
        raise ValueError(f'invalid public configuration type: {member}')
    dest.parent.mkdir(parents=True, exist_ok=True)
    if stat.S_ISDIR(kind):
        dest.mkdir(exist_ok=True)
    elif stat.S_ISREG(kind) and owner.st_nlink > 1:
        first = links.setdefault((owner.st_dev, owner.st_ino), dest)
        if first != dest:
            os.link(first, dest)
            return
        shutil.copyfile(source, dest)
    else:
        shutil.copyfile(source, dest, follow_symlinks=False)
    os.chown(dest, owner.st_uid, owner.st_gid, follow_symlinks=False)
    shutil.copystat(source, dest, follow_symlinks=False)
    if member.parts[0] == 'usr':
        TREE['check'](dest, member, record)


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


SQUASH = ('-noappend', '-comp', 'zstd', '-b', '1M', '-processors', '4', '-mem', '384M',
          '-no-progress', '-mkfs-time', '0', '-all-time', '0')
SQUASH_TOOL = '/usr/bin/mksquashfs'


def digest(path):
    with path.open('rb') as file:
        return file_digest(file, 'sha256').hexdigest()


def build_providers(tool, prefix=()):
    libraries = subprocess.check_output([*prefix, '/usr/bin/ldd', tool], text=True)
    providers = {tool}
    for line in libraries.splitlines():
        provider = line.strip().split(' => ')[-1].split(' (0x')[0]
        if provider.startswith('/'):
            providers.add(provider)
        elif not provider.startswith('linux-vdso.so.'):
            raise ValueError(f'unknown build provider for {tool}: {provider}')
    return subprocess.check_output([*prefix, '/usr/bin/sha256sum', *sorted(providers)], text=True)


def squash_key(root, excludes, providers):
    key = sha256()
    inodes = {}

    def add(row):
        key.update(json.dumps(row, separators=(',', ':'), ensure_ascii=True).encode())
        key.update(b'\n')

    def visit(path):
        relative = path.relative_to(root)
        info = path.lstat()
        attrs = [(name, os.getxattr(path, name, follow_symlinks=False).hex())
                 for name in sorted(os.listxattr(path, follow_symlinks=False))]
        payload = None
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink > 1:
                identity = (info.st_dev, info.st_ino)
                first = inodes.setdefault(identity, str(relative))
            else:
                first = str(relative)
            payload = ('content', digest(path)) if first == str(relative) else ('hardlink', first)
        elif stat.S_ISLNK(info.st_mode):
            payload = os.readlink(path)
        elif stat.S_ISCHR(info.st_mode) or stat.S_ISBLK(info.st_mode):
            payload = info.st_rdev
        add((str(relative), info.st_mode, info.st_uid, info.st_gid, attrs, payload))
        if stat.S_ISDIR(info.st_mode):
            for entry in sorted(path.iterdir()):
                if relative.parts or entry.name not in excludes:
                    visit(entry)

    add((1, SQUASH, excludes, providers))
    visit(root)
    return key.hexdigest()


def cached_squash(root, output, published, previous, providers, excludes=()):
    key = squash_key(root, excludes, providers)
    try:
        if previous.get('key') == key and previous.get('sha256') == digest(published):
            print(f'Recovery image cache hit for {output.name}', flush=True)
            return previous
    except OSError:
        pass
    print(f'Building recovery image {output.name}', flush=True)
    exclude_args = ('-e', *excludes) if excludes else ()
    run(SQUASH_TOOL, root, output, *SQUASH, *exclude_args)
    return {'key': key, 'sha256': digest(output)}



def build_initrd(root, output, published, previous, kernel):
    cache = Path('/run/enzimos-recovery-compression')
    scratch = root / cache.relative_to('/')
    scratch.mkdir(mode=0o700)
    try:
        # mkinitcpio still selects the files and emits its uncompressed early archive.
        helper = scratch/'compress'
        shutil.copyfile(DATA/'recovery-initrd-compress', helper)
        helper.chmod(0o700)
        provider = build_providers('/usr/bin/zstd', ('chroot', root))
        (scratch/'providers').write_text(provider)
        try:
            payload = previous.get('payload_bytes')
            if (type(payload) is int and 0 < payload <= published.stat().st_size
                    and isinstance(previous.get('key'), str)
                    and previous.get('sha256') == digest(published)):
                with published.open('rb') as image, (scratch/'previous-payload').open('wb') as tail:
                    image.seek(-payload, os.SEEK_END)
                    shutil.copyfileobj(image, tail, 1024 * 1024)
                (scratch/'previous-key').write_text(previous['key'] + '\n')
        except OSError:
            pass
        run('chroot', root, 'mkinitcpio', '-k', kernel, '-c', '/etc/mkinitcpio-recovery-env.conf',
            '-z', cache/'compress', '-g', '/boot/initrd.img')
        (root/'boot/initrd.img').rename(output)
        return {'key': (scratch/'key').read_text().strip(),
                'payload_bytes': int((scratch/'size').read_text()), 'sha256': digest(output)}
    finally:
        shutil.rmtree(scratch)


def kiosk_member(path):
    # The installed greetd overrides select the desktop-generated PAM and command.
    return Path('usr/lib/systemd/system/greetd.service.d') not in (path, *path.parents)


def check_linkage(root, *programs, library_path=None):
    command = ['chroot', root, '/usr/bin/env', 'LC_ALL=C']
    if library_path is not None:
        command.append(f'LD_LIBRARY_PATH={library_path}')
    linked = subprocess.check_output([*command, '/usr/bin/ldd', *programs], text=True)
    missing = [line.strip() for line in linked.splitlines() if '=> not found' in line]
    if missing:
        raise ValueError(f'missing recovery runtime dependencies: {", ".join(missing)}')


def recovery_sources(packages, system=Path('/')):
    database = system/'var/lib/pacman/local'
    desktop, = database.glob('enzimos-desktop-runtime-[0-9]*')
    return recovery_members(packages, desktop)


RESTORE = ('/usr/bin/restic', '/usr/bin/cryptsetup', '/usr/bin/btrfs',
           '/usr/lib/enzimos-recovery/enzimos-recovery-backup',
           '/usr/lib/enzimos-recovery/enzimos-recovery-helper',
           '/usr/lib/enzimos-recovery/enzimos-recovery-cli',
           '/usr/lib/enzimos-recovery/enzimos-recovery-auth')


HOST_TOOLS = (
    'python', 'mksquashfs', 'systemd-sysusers', 'systemd-hwdb', 'depmod',
    'chroot', 'mount', 'umount', 'unshare',
)
IMAGES = ('vmlinuz', 'initrd.img', 'base.sfs', 'usr.sfs')


def input_manifest(inventory, publisher, secure, system=Path('/')):
    packages = list(recovery_packages(system/'var/lib/pacman/local'))
    members = sha256()
    kernels = {}
    sources = recovery_sources(packages, system)
    desktop, = (system/'var/lib/pacman/local').glob('enzimos-desktop-runtime-[0-9]*')
    packages.append(desktop)
    for member in sorted(sources):
        source = system / member
        info = source.lstat()
        row = (str(member), info.st_ino, info.st_mode, info.st_uid, info.st_gid,
               info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        members.update(json.dumps(row).encode() + b'\n')
        if member.parent.parent == Path('usr/lib/modules') and member.name in ('vmlinuz', 'pkgbase'):
            kernels[str(member)] = digest(source)
    return {
        'inventory': inventory,
        'packages': {entry.name: (digest(entry/'files'), digest(entry/'mtree')) for entry in packages},
        'members': members.hexdigest(),
        'kernels': kernels,
        'templates': {name: digest(DATA/name) for name in (
            *TEMPLATE, 'package_tree.py', 'build-from-system.py', 'recovery-initrd-compress',
        )},
        'publisher': digest(publisher),
        'owner_boot': digest(secure) if secure.is_file() else None,
        'host_providers': {name: build_providers(f'/usr/bin/{name}') for name in HOST_TOOLS},
    }


def publication(inputs, slot):
    return {'inputs': json.loads(inputs.read_text()),
            'images': {name: digest(slot/name) for name in IMAGES}}


def publication_matches(receipt, inputs, slot):
    try:
        recorded = json.loads(receipt.read_text())
        if recorded['inputs'] != json.loads(inputs.read_text()):
            return False
        return recorded == publication(inputs, slot)
    except (OSError, ValueError, TypeError, KeyError):
        return False


def build(root, output, published, receipt):
    root.mkdir(mode=0o755)
    links = {}
    for member, record in sorted(recovery_sources(recovery_packages()).items()):
        copy_member(root, member, record, links)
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
    write(root, 'etc/sudoers.d/enzimos-recovery-unlock',
          'enzimos-recovery ALL=(root) NOPASSWD: /usr/lib/enzimos-recovery-env/recovery-env-prepare --unlock-stdin\n',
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
    check_linkage(root, '/usr/bin/greetd', *RESTORE)
    check_linkage(root, f'{compositor}/hyprland-current-build/enzimos-hyprland',
                  '/usr/bin/enzimos-recovery', library_path=f'{compositor}/prefix/lib')
    kernels = [path for path in (root/'usr/lib/modules').iterdir()
               if (path/'pkgbase').is_file() and (path/'pkgbase').read_text().strip() == 'linux']
    kernel, = kernels
    shutil.copy2(kernel/'vmlinuz', output/'vmlinuz')
    run('depmod', '-b', root, kernel.name)
    try:
        previous = json.loads(receipt.read_text())
        if not isinstance(previous, dict):
            previous = {}
    except (OSError, ValueError):
        previous = {}
    previous_initrd = previous.get('initrd.img')
    run('mount', '--bind', '/dev', root/'dev')
    try:
        run('mount', '--bind', '/proc', root/'proc')
        initrd = build_initrd(root, output/'initrd.img', published/'initrd.img',
                              previous_initrd if isinstance(previous_initrd, dict) else {}, kernel.name)
    finally:
        if os.path.ismount(root/'proc'):
            run('umount', root/'proc')
        run('umount', root/'dev')
    providers = build_providers(SQUASH_TOOL)
    images = {'initrd.img': initrd}
    for name, source, excludes in [('usr.sfs', root/'usr', ()), ('base.sfs', root, ('usr',))]:
        record = previous.get(name)
        images[name] = cached_squash(source, output/name, published/name,
                                     record if isinstance(record, dict) else {}, providers, excludes)
    (output/'artifacts.json').write_text(json.dumps(images, sort_keys=True) + '\n')


if __name__ == '__main__':
    match sys.argv[1:]:
        case ['--inputs', inventory, publisher, secure]:
            print(json.dumps(input_manifest(inventory, Path(publisher), Path(secure)), sort_keys=True))
        case ['--matches', receipt, inputs, slot]:
            sys.exit(0 if publication_matches(Path(receipt), Path(inputs), Path(slot)) else 1)
        case ['--record', inputs, slot]:
            print(json.dumps(publication(Path(inputs), Path(slot)), sort_keys=True))
        case args:
            build(*map(Path, args))
