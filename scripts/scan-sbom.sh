#!/bin/bash
# Copyright 2026 SK Telecom Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# scan-sbom.sh - former name of bomlens.sh, kept so existing commands and CI
# jobs keep working. It prints one notice on stderr and hands over.
set -e
echo "[NOTICE] scan-sbom.sh is now bomlens.sh. The old name still works." >&2
exec "${BASH:-bash}" "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/bomlens.sh" "$@"
