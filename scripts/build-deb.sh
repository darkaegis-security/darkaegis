#!/usr/bin/env bash
# Build a native evaluation package without installing anything on the build host.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
version=0.0.1~eval3~rc5~dev1
arch=$(dpkg --print-architecture)
if [[ $arch != amd64 || $(uname -m) != x86_64 ]]; then
    echo "The evaluation package currently targets native Debian/Ubuntu amd64." >&2
    exit 1
fi
for tool in dpkg-deb readelf; do
    command -v "$tool" >/dev/null || { echo "Required build tool missing: $tool" >&2; exit 1; }
done

source scripts/package-files.sh
install -d "$tree/DEBIAN"
install -Dm 0755 packaging/apt/apt-review "$tree/usr/lib/darkaegis/apt-review"
install -Dm 0644 packaging/apt/80darkaegis-review "$tree/etc/apt/apt.conf.d/80darkaegis-review"
install -Dm 0644 packaging/apt/darkaegis-apt-review@.service "$tree/usr/lib/systemd/system/darkaegis-apt-review@.service"

# Record the minimum glibc symbol version required by these native binaries.
glibc=$(readelf -VW "$tree"/usr/bin/{darkaegis-agent,dactl} | \
    sed -n 's/.*Name: GLIBC_\([0-9][0-9.]*\).*/\1/p' | sort -Vu | tail -1)
[[ -n $glibc ]]
cat > "$tree/DEBIAN/control" <<EOF
Package: darkaegis-agent
Version: $version
Architecture: amd64
Maintainer: DarkAegis <darkaegis-security@users.noreply.github.com>
Depends: libc6 (>= $glibc), libgcc-s1, systemd, init-system-helpers
Recommends: python3 (>= 3.11), gpgv
Description: DarkAegis local Linux security agent and operator console
 Collects selected host metadata and exposes local rule findings to dactl.
EOF
printf '%s\n' /etc/darkaegis/darkaegis.toml /etc/apt/apt.conf.d/80darkaegis-review > "$tree/DEBIAN/conffiles"
for script in postinst prerm postrm; do
    install -m 0755 "packaging/deb/$script" "$tree/DEBIAN/$script"
done
package="target/packages/darkaegis-agent_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$tree" "$stage/package.deb"
mv -- "$stage/package.deb" "$package"
echo "$package"
