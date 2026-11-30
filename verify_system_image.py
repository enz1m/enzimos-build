# SPDX-License-Identifier: MIT
"""Run the existing Arch trust review before the privileged image transaction."""
from pathlib import Path
import sys

from package_trust import verify_plan
from prepare_target_lab import public_cache


def main():
    cohort, output = map(Path, sys.argv[1:])
    keyring = cohort / 'keyring'
    packages = cohort / 'packages'
    verified = verify_plan(cohort / 'resolution/resolution.json', keyring, packages,
                           output / 'verification', cohort / 'trust-lock.json')
    public_cache(output / 'admission', keyring, packages, verified['packages'])


if __name__ == '__main__':
    main()
