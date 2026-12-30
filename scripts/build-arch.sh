#!/usr/bin/env bash
# Build a local pacman package with the same endpoint payload as the RPM.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
if (( EUID == 0 )); then
    echo "Run the builder as an ordinary user." >&2
    exit 1
fi
for tool in makepkg bsdtar zstd fakeroot; do
    command -v "$tool" >/dev/null || { echo "Required build tool missing: $tool" >&2; exit 1; }
done
source scripts/package-files.sh

install -m 0644 packaging/arch/{PKGBUILD,darkaegis-agent.install} "$stage/"
(
    cd "$stage"
    PKGDEST="$stage" BUILDDIR="$stage" PKGEXT=.pkg.tar.zst makepkg --nosign --noconfirm
)
packages=("$stage"/darkaegis-agent-*-x86_64.pkg.tar.zst)
[[ ${#packages[@]} == 1 && -f ${packages[0]} ]]
mkdir "$stage/check"
bsdtar -xf "${packages[0]}" -C "$stage/check"
diff -r "$tree/usr/lib/darkaegis/ebpf" "$stage/check/usr/lib/darkaegis/ebpf"
package="target/packages/${packages[0]##*/}"
mv -- "${packages[0]}" "$package"
echo "$package"
