# enzimOS Build Tools

Tools for checking enzimOS manifests, preparing package inputs, assembling
development installation media and running integration checks in disposable VMs.

## Build the installation ISO

`build_iso.py` builds the full enzimOS installation ISO from published
packages. It needs an x86_64 Linux system with root access, Python 3.11 or
newer, `gpg`, `tar`, `zstd` and about 60 GB of free disk space.

```sh
git clone https://github.com/enz1m/enzimos-build
cd enzimos-build
sudo python3 build_iso.py --output ~/enzimos-iso
```

The output directory receives the ISO (`enzimos-YYYYMMDD-x86_64.iso`), its SHA-256 checksum, a JSON summary of the package versions and the
assembler's `build.json`. Each build uses the newest published packages:

- Arch Linux packages from the Arch mirrors, checked against the Arch Linux
  master keys;
- enzimOS packages from the `enzimos` and `enzimos-os` repositories at
  [packages.enzim.dev](https://packages.enzim.dev), checked against the pinned
  enzimOS repository key;
- the default Flatpak apps from [flatpak.enzim.dev](https://flatpak.enzim.dev)
  and their Flathub runtimes.

The ISO carries one pacman-owned system image. The live installer applies its
kiosk configuration in RAM. Installation verifies and extracts the image and
installs the packages selected for NVIDIA or IPTS hardware from the
offline pool. The standard and LTS kernels are in the system image.

Fresh installations include fcitx5 and CJK fonts. To use the Chinese input
methods, run `sudo pacman -Syu fcitx5-chinese-addons` and add the desired input
method in Fcitx.

The generated recovery package is built with `makepkg` from `recovery-env/`.
It rebuilds the independent recovery image on the EFI system partition from
installed package files. The installed Secure Boot policy signs the recovery
UKIs with the machine's owner key.

This repository pins only the package names (`build_iso.py` and
`headless_plan.py`). The builder prepares an Arch build root from the
signature-checked Arch bootstrap image, so any distribution can host the
build. Root access prepares the build root and installs the verified packages
into the shared system image. The unprivileged ISO assembler runs inside the
build root, so the host kernel must allow unprivileged user namespaces.

The first build fills the package cache in the work directory
(`--work`, default `OUTPUT/work`). Later builds reuse the downloads. Use
`--fast` for quicker compression while testing and `--no-flatpak` to leave out
the offline apps. Supply `--secure-key` and `--secure-certificate` to sign the
boot files for firmware that trusts your own Secure Boot key.

The signed `enzimos-desktop-runtime` package supplies the live and installed desktops. It includes the private compositor,
aquamarine, the matching scene plugin, the Shell, portal backends and the
private Xwayland companion. The assembler checks the companion executable,
license and runtime packages against the desktop build receipt and the Arch
cohort. New production media requires `enzimos-desktop-runtime` 0.1.0-52,
`enzimos-native-policy` 0.1.0-216, `enzimos-recovery-env` 0.1.0-19,
and `enzimos-native-runtime` 0.2.1-49 or later. It also requires
`enzimos-installer` 0.2.3-25 and `enzimos-iso-runtime-layout` 0.1.0-31
or later. The installer continues to validate older media and package identities.

The runtime layout must record the same source revisions as the installer and
Rust runtime archives. Refresh both trees from the clean checkouts used by
those builds before packaging the layout.

```sh
python3 stage_runtime_layout.py STAGED_LAYOUT INSTALLER_CHECKOUT PACKAGES_CHECKOUT
```

### Check the image in a VM

Install the image unattended in a local QEMU/KVM VM from this checkout:

```sh
python3 -c "import install_iso_vm as v; print(v.run('install', 'uefi', '/tmp/enzimos-vm',
    iso='$HOME/enzimos-iso/enzimos-YYYYMMDD-x86_64.iso', guest_ram_mib=4096))"
```

The shared image is read from the media and unpacked directly on the target.
The installer stages only selected hardware packages in RAM. Use at least
4 GiB of guest RAM and about 8 GiB of available host memory. A 64 GiB target
disk gives the release fixture room for the bundled apps, swap and recovery.
The installer calculates the minimum before partitioning. NVIDIA graphics
and IPTS packages can increase the requirement.

The media manifest records installed package and model sizes, the unpacked
desktop stage, and the uncompressed OSTree objects for the offline Flatpaks.
The installer also reserves a 6 GiB boot partition for kernels and recovery,
64 MiB for alignment and encryption metadata, and free space for Btrfs,
snapshots and updates. Swap uses 1–8 GiB based on detected RAM or the explicit
unattended swap size.

### Build signed UEFI media

For an owner-managed machine, provide a private PEM key and its X.509 PEM
certificate using `--secure-key` and `--secure-certificate`. Firmware must
trust that certificate in its UEFI signature database (`db`) to launch the
media directly. The live installer and its rescue environment are unified
kernel images (UKIs) with embedded command lines and initrds. The live
initrd binds the squashfs and the installer checksum list to the signed UKI.

For the shim/MOK profile, also pass `--secure-shim SHIM_DIR`.
Obtain Debian's `shim-signed 1.51+16.1-2` and
`shim-helpers-amd64-signed 1+16.1+2` for amd64 from a signature-verified Debian
repository. Extract their files into a new input directory as follows.

| Input file | Path in the Debian package |
| --- | --- |
| `shimx64.efi.signed` | `usr/lib/shim/shimx64.efi.signed` |
| `mmx64.efi.signed` | `usr/lib/shim/mmx64.efi.signed` |
| `shim-signed.copyright` | `usr/share/doc/shim-signed/copyright` |
| `shim-helpers-amd64-signed.copyright` | `usr/share/doc/shim-helpers-amd64-signed/copyright` |

The assembler checks the exact reviewed bytes. Use a mode-0600 private key.
The builder stages signing inputs in a private temporary filesystem.

```sh
sudo python3 build_iso.py --output /build/enzimos-secure-media \
    --secure-key /private/media.key --secure-certificate /private/media.pem \
    --secure-shim /private/reviewed-debian-shim
```

The shim profile uses firmware trust in the Microsoft third-party UEFI
CA and requires an attended enrollment of the media certificate with
MokManager on the first boot from the medium. Acknowledge shim's initial
verification failure, press a key when prompted, then choose **Enroll key from
disk → ENZIMOS_EFI → ENROLL_THIS_KEY.cer**. Choose **View key 0** and compare the
displayed SHA-1 fingerprint with the release's separately published enrollment
fingerprint. Confirm with **Continue → Yes → Reboot**. Use the release's SHA-256
fingerprint to verify the DER file independently.

The Secure Boot menu uses systemd-boot and ukify from systemd 257 or later.
The EFI boot partition carries one signed UKI with **Install**, **Text install**
and **Rescue** profiles. Each profile supplies its own kernel command line.
Limine boots the same kernel and initramfs on BIOS. The Rescue profile starts
the independent RAM-root recovery program as PID 1, without loading the live
desktop.

For an encrypted erase installation, enable **Secure Boot** in the installer and
confirm that you saved the displayed disk recovery key. The installer creates
a separate per-machine key and adds a boot entry that runs shim. At the first
restart, press a key when shim prompts and choose **Enroll key from disk**.
Choose the installed EFI System Partition, then select **ENROLL_THIS_KEY.cer**
in its top folder.
Check the fingerprint shown by MokManager against the installer result,
then choose **Continue → Yes → Reboot**. Firmware PK, KEK and db keep their
existing trust policy. Alongside installation uses a separate enzimOS ESP.

The machine key resides in the LUKS-encrypted, root-owned control volume.
Only the public certificate and signed EFI images are on the installed ESP.
Keep the media key on the signing host. To supply an owner key trusted
by firmware db, stage `/run/enzimos-owner-key/{owner.key,owner.crt,owner.cer}`
on the live system.

The builder produces the unsigned ISO when invoked without signing flags.
Qualify the signed media and installed update and recovery paths, driver
loading and the intended firmware revocation coverage before promoting this
profile to production.

### Build with a development desktop package

Use `build_install_iso.py --desktop-package ARCHIVE` with the reviewed native
package reports and Arch cohort. `build_iso.py` takes the signed desktop
package from the system repository.

### IPTS touch and pen

Build [iptsd v3.1.1](https://github.com/linux-surface/iptsd/tree/v3.1.1) with
Meson, prefix `/usr`, systemd support and `-Ddebug_tools=[]`, and install it
to a temporary `DESTDIR`. Add the daemon to the desktop stage with:

```sh
sudo python3 stage_surface_touch.py ~/my-desktop --iptsd-stage "$IPTSD_STAGE"
```

When `enzimos-driver-ipts` is published, the ISO bundles it and the matching
Arch build dependencies. The installer selects that cohort only when it
detects the IPTS MEI client. DKMS's pacman hooks build for Linux and Linux LTS
and rebuild on kernel and header updates. The live installer uses external
input or firmware-supported input.

For signature-enforcing kernels, configure DKMS's `mok_signing_key` and
`mok_certificate` in `/etc/dkms/framework.conf.d/` before rebuilding against
the enrolled certificate. Keep the private key on the installed machine.

## Refresh a cached Arch cohort

For a cached development cohort, `acquire_packages.py` normally fetches every
archive from the plan's dated `repository_snapshot`. A package record can
specify its own `repository_snapshot` to refresh one package without changing
the baseline. Use the replacement's URL, archive size and SHA-256 from its
snapshot metadata. Verify the package signature and resolve dependencies
against the complete resulting cohort.

## Validate the manifests

Clone [enzimOS Manifests](https://github.com/enz1m/enzimos-manifests) alongside
this repository. Pass its path explicitly if you check it out somewhere else.

```sh
python3 cli.py validate --manifests ../enzimos-manifests
python3 cli.py plan --manifests ../enzimos-manifests
```

`validate` checks the distribution policy and app catalogue. `plan` lists
the required artifacts and outstanding release checks.

## Build and test

The manifest CLI requires Python 3.11 or newer. Use Python 3.14 or newer for
the full test suite and Zstandard package audits.

```sh
python3 -m unittest discover -s tests
```

Keep [enzimOS Packages](https://github.com/enz1m/enzimos-packages) and the
[Installer Backend](https://github.com/enz1m/enzimos-installer) beside this
checkout for the policy staging and boot menu tests. The suite runs offline
and uses temporary files and synthetic fixtures.

- `signed_bootstrap.py` and `package_trust.py` verify separately supplied
  bootstrap and package inputs.
- `build_native_policy.py` builds the native policy package in a
  network-disabled sandbox. `build_system_backend.py` builds the matching
  System1 activation package from the Packages checkout.
- `build_install_iso.py` assembles development media from a verified package
  cohort, the desktop stage and reviewed runtime packages. Run it with
  `--help` for the accepted inputs.
- `install_iso_vm.py` checks separately built images using disposable VM disks.

Full image assembly requires reviewed inputs and built packages for Packages,
Installer Backend, Remote Access, Recovery UI and Updates, plus a staged
desktop with the graphical installer. Include `linux-firmware-marvell` explicitly
in the package cohort so the live and installed systems can load Marvell Wi-Fi
firmware. By default the five runtime source
checkouts go beside this repository. Use `--runtime-repos` to point at another
parent directory and `--installer-build` for the paired runtime package summary.
Legacy development media can include an archived recovery package with `--recovery-env-build`.
`recovery_env.py` takes the ESP publisher and the initramfs root script from
`recovery-env/`. On an owner-signed install the publisher asks the native policy
for owner-signed recovery UKIs instead of writing the split-kernel entry, and the
initramfs refuses images that differ from the digests on the signed command line.

For standalone recovery assembly, pass `--lock PLAN --keyring TRUSTED_KEYRING`.
The detached OpenPGP signature is read from `PLAN.sig`. The JSON plan contains
`arch` (`x86_64`), a `packages` array of objects with `filename` and `sha256`,
and a `providers` object mapping ambiguous virtual dependencies to package
names. Each locked archive must occur in exactly one input directory.

Prepare the release Flatpak inputs from the signed enzimOS repository:

```sh
python3 -B prepare_flatpak_media.py --output /path/to/new-flatpak-media \
  --flathub-descriptor /path/to/flathub.flatpakrepo
```

The export uses a private Flatpak installation and disables automatic related
downloads. Update `default-flatpaks.txt` for fleet changes and `offline_refs()`
in `build_install_iso.py` for runtime branch or extension changes. The complete
mirror includes the WebKit, GNOME and Freedesktop platforms, locale and codec
extensions, both Mesa variants and Intel VA-API. The Flathub companion carries
just the graphics extensions. Each mirror also carries its collection indexes.
Export and official media assembly both reject missing or extra refs.

Compare builds using the ref names and commits under both repositories’
`refs/` directories and the two inventories `enzimos/system-packages.txt` and
`enzimos/packages.txt`. Use matching repository snapshots for comparisons.
The public repositories move, and the trust review dates, package installation
times and filesystem creation times can change the image digest.

Pass its `flathub/` and `enzimos/` directories as `--flatpak` and
`--enzimos-flatpak`. The installer keeps the online remotes as the apps’
origins and installs the selected refs and runtimes from the media. Use
installer 0.2.0-5 or newer for a single native package transaction. Files,
Terminal, Text and Store are native packages. Task Manager is a signed Flatpak.

The build and VM scripts require the corresponding Linux tools, such as
bubblewrap, makepkg, QEMU and firmware. Use a fresh output directory for each
run. A development image still needs separate release and hardware qualification.

## VM scenarios

Some explicit scenarios need additional input paths.

| Scenario | Input |
| --- | --- |
| `delivery-display-theme` | `ENZIMOS_VM_THEME_SCRIPT` for the Plymouth script |
| `delivery-enroll` | `ENZIMOS_VM_MEDIA_OWNER_CERTIFICATE` for the public certificate |
| `desktop-refresh-stage` | `ENZIMOS_VM_DESKTOP_STAGE` for the staged desktop |
| `mcp-center` | `ENZIMOS_VM_MCP_BUILD_SUMMARY` for the reviewed runtime summary |

Development images with an injected SSH key use guest port `22222`. Set
`ENZIMOS_VM_SSH_GUEST_PORT=22222` and choose the local loopback forward with
`ENZIMOS_VM_SSH_PORT`. The older desktop scenarios exercise their original
fixture media. Use synthetic credentials in VM fixtures.

The backup qualification tools take explicit paths. For app backups, supply
`--baseline`, `--toolroot` and `--trust-lock`. For SMB backups, supply
`--source`, `--keyring` and `--trust-lock`.

Set `ENZIMOS_LAB_LIMITS=1` to opt in to lower-priority serial lab jobs. Set
`ENZIMOS_BUILD_RESERVE_GIB` to reserve additional disk space.

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).

## License

[MIT](LICENSE)
