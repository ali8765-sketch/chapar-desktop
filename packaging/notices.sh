#!/bin/bash
# Prints the licence texts of every module that is compiled into the programs.
# Usage: notices.sh "<go build tags>" <package>...   (GOOS is taken from the environment)
set -euo pipefail
tags=$1
shift
echo "Chapar is free software under the GPL-3.0-or-later. It contains the software listed below."
echo
go list -deps -tags "$tags" -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' "$@" | sort -u |
  while IFS='|' read -r path version dir; do
    [ -n "$dir" ] || continue
    found=
    for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/License* "$dir"/COPYING* "$dir"/NOTICE*; do
      [ -f "$f" ] || continue
      found=1
      printf '======== %s %s (%s)\n\n' "$path" "$version" "$(basename "$f")"
      cat "$f"
      printf '\n\n'
    done
    if [ -z "$found" ]; then
      echo "no licence file: $path $version" >&2
      printf '======== %s %s\n\n(no licence file in the module)\n\n' "$path" "$version"
    fi
  done
if [ "${GOOS:-linux}" = windows ]; then
  cat <<'TXT'
======== Wintun (wintun.dll, part of github.com/sagernet/sing-tun)

The unmodified, signed wintun.dll of https://www.wintun.net, Copyright (C) 2018-2021 WireGuard LLC.
All Rights Reserved. It is distributed here with software that uses it only through the permitted API, under the
"Prebuilt Binaries License": https://git.zx2c4.com/wintun/tree/prebuilt-binaries-license.txt
TXT
fi
