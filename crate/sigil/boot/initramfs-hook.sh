#!/bin/sh
# Copy sigil into the initramfs so live-premount can Scry/De-scribe before pivot.

PREREQ=""
prereqs() { echo "$PREREQ"; }
case $1 in
prereqs) prereqs; exit 0 ;;
esac

. /usr/share/initramfs-tools/hook-functions

for p in /usr/local/bin/sigil /usr/bin/sigil /bin/sigil; do
    if [ -x "$p" ]; then
        copy_exec "$p" /bin
        break
    fi
done

# Include the trusted boot signer. Never copy a private key into the initrd.
if [ -e /etc/sigil/boot-signer.pub ] || [ -L /etc/sigil/boot-signer.pub ]; then
    magic=$(dd if=/etc/sigil/boot-signer.pub bs=1 count=4 2>/dev/null || true)
    if [ "$magic" != SGIP ]; then
        echo "Sigil: /etc/sigil/boot-signer.pub must be a public .pub file created by sigil keygen." >&2
        exit 1
    fi
    mkdir -p "$DESTDIR/etc/sigil"
    cp /etc/sigil/boot-signer.pub "$DESTDIR/etc/sigil/boot-signer.pub"
    chmod 644 "$DESTDIR/etc/sigil/boot-signer.pub"
else
    # This hook is installed only for Sigil boot. The boot medium may not be mounted
    # while the initrd is built, so every build without a pinned signer is refused.
    cat >&2 <<'SIGIL_MSG'
Sigil: no pinned boot signer at /etc/sigil/boot-signer.pub. An initrd built without it will refuse to boot a signed Sigil boot image and stop in an emergency shell.
To pin the signer you trust (use your signing .sgk or its .pub file; only the public key is written):
  sudo mkdir -p /etc/sigil
  sudo sigil identity export-public ./me.sgk -o /etc/sigil/boot-signer.pub
  sudo update-initramfs -u
To build anyway, for example if every Sigil boot image is unsigned (a pinned key also requires a signature):
  sudo env SIGIL_BOOT_ALLOW_UNPINNED=1 update-initramfs -u
SIGIL_MSG
    if [ "${SIGIL_BOOT_ALLOW_UNPINNED:-}" = 1 ]; then
        echo "Sigil: warning: SIGIL_BOOT_ALLOW_UNPINNED=1 is set; building the initrd without a pinned boot signer." >&2
    else
        echo "Sigil: refusing to build the initrd." >&2
        exit 1
    fi
fi
