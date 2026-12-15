#!/bin/sh
set -eu
if [ "$(id -u)" != 0 ]; then echo 'Run this installer with sudo.' >&2; exit 1; fi
if [ "$#" != 1 ] || [ ! -f "$1" ]; then echo 'Usage: sudo ./install-systemd.sh /path/to/daumblock-binary' >&2; exit 1; fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install -d /usr/local/bin /usr/local/lib/sysusers.d /etc/default
install -m 755 "$1" /usr/local/bin/daumblock
install -m 644 "$script_dir/systemd/daumblock.sysusers" /usr/local/lib/sysusers.d/daumblock.conf
systemd-sysusers /usr/local/lib/sysusers.d/daumblock.conf
install -m 644 "$script_dir/systemd/daumblock.service" /etc/systemd/system/daumblock.service
if [ ! -f /etc/default/daumblock ]; then install -m 644 "$script_dir/systemd/daumblock.default" /etc/default/daumblock; fi
systemctl daemon-reload
echo 'Installed. Review /etc/default/daumblock, then run: systemctl enable --now daumblock'
