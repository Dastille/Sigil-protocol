#!/bin/bash
# dracut module: put sigil in the initramfs and mend before sysroot mount.

check() {
    require_binaries sigil || return 1
    return 0
}

depends() {
    return 0
}

install() {
    inst_multiple sigil mkdir mount umount
    if [ -e /etc/sigil/boot-signer.pub ] || [ -L /etc/sigil/boot-signer.pub ]; then
        # Never copy a private key into the initrd.
        magic=$(dd if=/etc/sigil/boot-signer.pub bs=1 count=4 2>/dev/null || true)
        if [ "$magic" != SGIP ]; then
            echo "Sigil: /etc/sigil/boot-signer.pub must be a public .pub file created by sigil keygen." >&2
            return 1
        fi
        inst_simple /etc/sigil/boot-signer.pub /etc/sigil/boot-signer.pub || return 1
        unset magic
    fi
    inst_hook pre-mount 90 "$moddir/mend.sh"
}
