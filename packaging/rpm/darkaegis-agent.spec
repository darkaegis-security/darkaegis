# Cargo and the collector builders stage native artifacts before rpmbuild.
%global debug_package %{nil}
%global _build_id_links none
# The prebuilt BPF objects need their original sections and relocations.
# The builder checks every collector again after RPM processing.
%undefine __brp_strip
%undefine __brp_strip_comment_note
%undefine __brp_strip_lto

Name: darkaegis-agent
Version: 0.0.1
Release: 0.5.eval3.rc5.dev1%{?dist}
Summary: Local Linux security agent and operator console
License: LicenseRef-DarkAegis
URL: https://darkaegis.io/edr.html
Source0: endpoint.tar
ExclusiveArch: x86_64
Requires: systemd

%description
DarkAegis collects selected local security metadata. Use the included
dactl command to review findings, coverage and response actions.

%install
mkdir -p "%{buildroot}"
tar -C "%{buildroot}" -xf "%{SOURCE0}"

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now darkaegis-agent.service || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    if [ "$1" -ge 1 ]; then
        systemctl try-restart darkaegis-agent.service || :
    fi
fi

%files
%defattr(-,root,root,-)
%dir /etc/darkaegis
%config(noreplace) /etc/darkaegis/darkaegis.toml
/usr/bin/darkaegis-agent
/usr/bin/dactl
/usr/lib/darkaegis
/usr/lib/systemd/system/darkaegis-agent.service
/usr/share/doc/darkaegis-agent
