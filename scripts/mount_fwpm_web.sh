#!/bin/sh
# Bind-mount ZTE's built-in generic FWPM virtual server page onto the
# enterprise NAT menu target without touching the read-only rootfs.
# Designed for LXC host pre-start hook:
#   lxc.hook.pre-start = /userconfig/mount_fwpm_web.sh

PATH=/sbin:/usr/sbin:/bin:/usr/bin
SRC=/home/httpd/app_virtual_conf_t.gch
DST=/home/httpd/app_virtual_conf_t_zq.gch

if [ -f "$SRC" ] && [ -f "$DST" ]; then
    grep -q "app_virtual_conf_t_zq.gch" /proc/mounts || mount -o bind "$SRC" "$DST" 2>/dev/null
fi

exit 0
