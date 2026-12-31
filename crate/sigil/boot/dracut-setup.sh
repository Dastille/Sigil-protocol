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
            # dracut ignores the return value of a module's install function.
            exit 1
        fi
        inst_simple /etc/sigil/boot-signer.pub /etc/sigil/boot-signer.pub || exit 1
        unset magic
    else
    # This hook is installed only for Sigil boot. The boot medium may not be mounted
    # while the initrd is built, so every build without a pinned signer is refused.
    cat >&2 <<'SIGIL_MSG'
Sigil: no pinned boot signer at /etc/sigil/boot-signer.pub. An initrd built without it will refuse to boot a signed Sigil boot image and stop in an emergency shell.
To pin the signer you trust (use your signing .sgk or its .pub file; only the public key is written):
  sudo mkdir -p /etc/sigil
  sudo sigil identity export-public ./me.sgk -o /etc/sigil/boot-signer.pub
  sudo dracut --force
To build anyway, for example if every Sigil boot image is unsigned (a pinned key also requires a signature):
  sudo env SIGIL_BOOT_ALLOW_UNPINNED=1 dracut --force
SIGIL_MSG
        if [ "${SIGIL_BOOT_ALLOW_UNPINNED:-}" = 1 ]; then
            echo "Sigil: warning: SIGIL_BOOT_ALLOW_UNPINNED=1 is set; building the initrd without a pinned boot signer." >&2
        else
            echo "Sigil: refusing to build the initrd." >&2
            # dracut ignores the return value of a module's install function.
            exit 1
        fi
    fi
    inst_hook pre-mount 90 "$moddir/mend.sh"
}
