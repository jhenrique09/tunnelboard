# SPDX-FileCopyrightText: 2026 José Henrique
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build-time generated trust roots for bundled driver image archives.

The source checkout intentionally contains no trusted release images. The desktop
packager writes a generated copy of this module into its isolated build staging
directory and never modifies this tracked placeholder.
"""

try:
    from _tunnelboard_embedded_catalogue import CATALOGUE, SCHEMA_VERSION
except ImportError:
    SCHEMA_VERSION = 1
    CATALOGUE: dict[str, object] = {}
