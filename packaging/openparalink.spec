Name:           openparalink
Conflicts:      vpn-applications
Version:        2.7.2
Release:        1%{?dist}
Summary:        Open-source parallel VPN manager for Linux
License:        GPL-3.0-or-later
Source0:        openparalink-v%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  python3
Requires:       python3 >= 3.11
Requires:       python3-pyqt6 openvpn >= 2.6 NetworkManager NetworkManager-openvpn
Requires:       nftables iproute iputils curl ca-certificates sudo util-linux shadow-utils kf6-kwallet kdialog polkit libsecret
Requires:       bash coreutils grep sed procps-ng
Suggests:       firewalld tcpdump wireguard-tools
%description
Graphical management of multiple independent OpenVPN network namespaces.
Development beta; not affiliated with Proton.
%prep
%autosetup -n openparalink-v%{version}
%build
# No compiled binaries.
%install
python3 packaging/stage-native.py %{buildroot}
%pre
# Standalone installations must be removed before package-managed upgrades.
if [ -e /usr/local/sbin/vpn-appsctl ]; then
 echo 'Remove standalone installation first, retaining profiles.' >&2; exit 1
fi
if [ -x /usr/lib/openparalink/native-preflight.sh ]; then /usr/lib/openparalink/native-preflight.sh || exit 1; fi
%post
/usr/lib/openparalink/native-setup.sh
%preun
if [ "$1" = 0 ]; then /usr/lib/openparalink/uninstall-root.sh keep || exit 1; fi
%files
/usr/bin/openparalink
/usr/bin/openparalinkctl
/usr/lib/openparalink/
/usr/share/applications/openparalink.desktop
/usr/share/icons/hicolor/scalable/apps/openparalink.svg
/usr/share/doc/openparalink/
%license /usr/share/licenses/openparalink/LICENSE
