#!/usr/bin/env bash
# Build as an ordinary user. No package installation or service changes.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
for tool in rpmbuild rpm rpm2cpio cpio; do
    command -v "$tool" >/dev/null || { echo "Required build tool missing: $tool" >&2; exit 1; }
done
source scripts/package-files.sh

top="$stage/rpmbuild"
mkdir -p "$top"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}
# The build payload contains only the files staged by package-files.sh.
tar -C "$tree" -cf "$top/SOURCES/endpoint.tar" etc usr
rpmbuild --define "_topdir $top" --define "_tmppath $stage" --define "_buildhost localhost" \
    -bb packaging/rpm/darkaegis-agent.spec
rpms=("$top"/RPMS/x86_64/darkaegis-agent-*.rpm)
[[ ${#rpms[@]} == 1 && -f ${rpms[0]} ]]
# Detect toolchains that discard required BPF sections during RPM processing.
mkdir "$stage/check"
rpm2cpio "${rpms[0]}" | (cd "$stage/check" && cpio -idm --quiet --no-absolute-filenames)
for object in "$objects"/*; do
    cmp "$object" "$stage/check/usr/lib/darkaegis/ebpf/${object##*/}" || {
        echo "Collector changed during RPM processing. Do not install." >&2
        exit 1
    }
done
package="target/packages/${rpms[0]##*/}"
mv -- "${rpms[0]}" "$package"
echo "$package"
