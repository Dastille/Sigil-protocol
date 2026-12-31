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

# Include the trusted boot signer, if configured. Never copy a private key into the initrd.
if [ -e /etc/sigil/boot-signer.pub ] || [ -L /etc/sigil/boot-signer.pub ]; then
    magic=$(dd if=/etc/sigil/boot-signer.pub bs=1 count=4 2>/dev/null || true)
    if [ "$magic" != SGIP ]; then
        echo "Sigil: /etc/sigil/boot-signer.pub must be a public .pub file created by sigil keygen." >&2
        exit 1
    fi
    mkdir -p "$DESTDIR/etc/sigil"
    cp /etc/sigil/boot-signer.pub "$DESTDIR/etc/sigil/boot-signer.pub"
    chmod 644 "$DESTDIR/etc/sigil/boot-signer.pub"
fi
