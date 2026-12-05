# SPDX-License-Identifier: MIT
"""Package identities for roles retained across the rolling package replacement."""

REPLACEMENTS = {
    'enzimos-desktop-runtime': 'enzimos-desktop-runtime-v2',
    'enzimos-native-policy': 'enzimos-native-policy-v2',
    'enzimos-recovery-env': 'enzimos-recovery-env-v2',
    'enzimos-rust-packages': 'enzimos-rust-packages-v2',
}


def package_names(role):
    """Return the preferred identity followed by the historical identity."""
    return (REPLACEMENTS[role], role) if role in REPLACEMENTS else (role,)
