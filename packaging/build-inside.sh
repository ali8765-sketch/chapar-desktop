#!/bin/bash
# Runs in the builder container, called by build.sh. The source is mounted read-only; results go to /out.
# shellcheck disable=SC2030,SC2031 # each target sets its own Go variables in its own subshell, on purpose
set -euo pipefail
work=$(mktemp -d)
cp -R /src "$work/src"
cd "$work/src"
b=github.com/chapar-vpn/desktop/internal/buildinfo
vars="-X $b.Version=$VERSION -X $b.APIBase=$CHAPAR_API_BASE -X $b.AllowedHosts=$CHAPAR_ALLOWED_HOSTS"
vars+=" -X $b.GoogleClientID=$CHAPAR_GOOGLE_CLIENT_ID -X $b.GoogleClientSecret=$CHAPAR_GOOGLE_CLIENT_SECRET"
vars+=" -X $b.Repo=$CHAPAR_REPO"

linux() (
  export CGO_ENABLED=1 GOOS=linux GOARCH=amd64
  root=$work/deb
  install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/chapar" "$root/usr/lib/systemd/system" \
    "$root/usr/share/applications" "$root/usr/share/doc/chapar"
  echo "== Linux programs"
  go build -trimpath -tags desktop,production,webkit2_41 -ldflags "-s -w $vars" -o "$root/usr/bin/chapar" ./cmd/chapar
  CGO_ENABLED=0 go build -trimpath -tags with_utls -ldflags "-s -w $vars" -o "$root/usr/lib/chapar/chapar-helper" ./cmd/chapar-helper
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w $vars" -o "$root/usr/bin/chaparctl" ./cmd/chaparctl
  echo "== .deb"
  install -m 644 packaging/linux/chapar-helper.service "$root/usr/lib/systemd/system/"
  install -m 644 packaging/linux/chapar.desktop "$root/usr/share/applications/"
  install -Dm 644 cmd/chapar/icon/chapar.svg "$root/usr/share/icons/hicolor/scalable/apps/chapar.svg"
  for size in 48 128 256; do
    install -d "$root/usr/share/icons/hicolor/${size}x$size/apps"
    rsvg-convert -w $size -h $size cmd/chapar/icon/chapar.svg -o "$root/usr/share/icons/hicolor/${size}x$size/apps/chapar.png"
  done
  { cat LICENSE; echo; bash packaging/notices.sh with_utls,desktop,production,webkit2_41 ./cmd/...; } >"$root/usr/share/doc/chapar/copyright"
  sed -e "s|@VERSION@|$VERSION|" -e "s|@REPO@|$CHAPAR_REPO|" packaging/linux/debian/control >"$root/DEBIAN/control"
  install -m 755 packaging/linux/debian/postinst packaging/linux/debian/prerm packaging/linux/debian/postrm "$root/DEBIAN/"
  chmod -R go-w "$root"
  dpkg-deb --root-owner-group -Zxz --build "$root" "/out/chapar_${VERSION}_amd64.deb"
)

windows() (
  export CGO_ENABLED=0 GOOS=windows GOARCH=amd64
  dist=$work/win
  mkdir -p "$dist"
  echo "== Windows programs"
  (cd packaging/windows && GOOS=linux go run github.com/tc-hib/go-winres@v0.3.3 make --in winres.json \
    --arch amd64 --file-version "$VERSION.0" --product-version "$VERSION.0" --out "$work/rsrc")
  cp "$work"/rsrc_windows_amd64.syso cmd/chapar/
  cp "$work"/rsrc_windows_amd64.syso cmd/chapar-helper/
  go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui $vars" -o "$dist/chapar.exe" ./cmd/chapar
  go build -trimpath -tags with_utls -ldflags "-s -w $vars" -o "$dist/chapar-helper.exe" ./cmd/chapar-helper
  echo "== setup"
  convert -background none cmd/chapar/icon/chapar.png -define icon:auto-resize=256,64,48,32,16 "$dist/chapar.ico"
  sed 's/$/\r/' LICENSE >"$dist/LICENSE.txt"
  bash packaging/notices.sh with_utls,desktop,production ./cmd/chapar ./cmd/chapar-helper | sed 's/$/\r/' >"$dist/THIRD-PARTY-NOTICES.txt"
  makensis -V2 "-DVERSION=$VERSION" "-DDIST=$dist" "-DOUT=/out/chapar-setup-$VERSION.exe" packaging/windows/chapar.nsi
)

pids=()
if [ "$WHAT" != windows ]; then linux & pids+=($!); fi
if [ "$WHAT" != linux ]; then windows & pids+=($!); fi
for p in "${pids[@]}"; do wait "$p"; done
cd /out
find . -maxdepth 1 -name "chapar*$VERSION*" ! -name '*.txt' -printf '%f\n' | sort | xargs sha256sum >SHA256SUMS
chown "$OWNER" ./*
