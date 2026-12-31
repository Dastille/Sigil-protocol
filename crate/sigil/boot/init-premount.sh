#!/bin/sh
# Fallback if live-boot is not in use: scan disks for a boot Sigil and mend.

PREREQ=""
prereqs() { echo "$PREREQ"; }
case $1 in
prereqs) prereqs; exit 0 ;;
esac

if [ -f /scripts/functions ]; then
    . /scripts/functions
fi

SIGIL=
if command -v sigil >/dev/null 2>&1; then
    SIGIL=$(command -v sigil)
elif [ -x /bin/sigil ]; then
    SIGIL=/bin/sigil
fi
[ -n "$SIGIL" ] || exit 0

# Public key of the trusted boot signer. Rebuild the initrd after adding or changing it.
BOOT_SIGNER=/etc/sigil/boot-signer.pub

sigil_mend() {
    if [ -e "$BOOT_SIGNER" ] || [ -L "$BOOT_SIGNER" ]; then
        "$SIGIL" boot mend "$@" --signer "$BOOT_SIGNER"
    else
        "$SIGIL" boot mend "$@"
    fi
}

sigil_signer_message() {
    case $1 in
        11)
            echo "Sigil: this Sigil is not trusted: its signature or the configured signer key is invalid or unreadable."
            ;;
        10)
            echo "Sigil: the signer is not trusted: a trusted signer is configured, but this Sigil has no .sig."
            ;;
        *)
            echo "Sigil: the signer is not trusted. Sigil will not boot it."
            ;;
    esac
    echo "Sigil: to pin a trusted signer, copy its .pub file (created by sigil keygen) to $BOOT_SIGNER and rebuild the initrd."
}

mkdir -p /run/sigil
sigil_mend --scan --stage /run/sigil
st=$?
case $st in
    0|3) exit 0 ;;
    2)
        echo "Sigil: this Sigil is too damaged to boot." >&2
        if command -v panic >/dev/null 2>&1; then panic "Sigil: too damaged"; fi
        exec /bin/sh
        ;;
    8|9|10|11)
        sigil_signer_message "$st" >&2
        if command -v panic >/dev/null 2>&1; then panic "Sigil: signer or signature is not trusted"; fi
        exec /bin/sh
        ;;
    *)
        exit 0
        ;;
esac
