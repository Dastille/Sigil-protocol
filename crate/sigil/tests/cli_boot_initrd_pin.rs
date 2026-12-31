//! Building an initrd with the Sigil boot hooks requires a pinned boot signer.
#![cfg(unix)]
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn sigil(d: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn initrd_builders_require_a_boot_signer_unless_explicitly_overridden() {
    let d = common::scratch("initrd-pin");
    let dir = d.path();
    assert!(sigil(dir, &["keygen", "-o", "signer.sgk"]).status.success());
    let config = dir.join("boot-signer.pub");
    let functions = dir.join("hook-functions");
    fs::write(&functions, "copy_exec() { :; }\n").unwrap();

    for name in ["initramfs-hook.sh", "dracut-setup.sh"] {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("boot")
            .join(name);
        let body = fs::read_to_string(src)
            .unwrap()
            .replace("$DESTDIR/etc/sigil", "@@DESTDIR_SIGIL@@")
            .replace(
                "inst_simple /etc/sigil/boot-signer.pub /etc/sigil/boot-signer.pub",
                "inst_simple @@SOURCE@@ @@DESTDIR_SIGIL@@/boot-signer.pub",
            )
            .replace("/etc/sigil/boot-signer.pub", &config.display().to_string())
            .replace("@@SOURCE@@", &config.display().to_string())
            .replace("@@DESTDIR_SIGIL@@", "$DESTDIR/etc/sigil")
            .replace(
                "/usr/share/initramfs-tools/hook-functions",
                &functions.display().to_string(),
            );
        let script = dir.join(name);
        fs::write(&script, &body).unwrap();
        let dest = dir.join(format!("dest-{name}"));

        let run = |over: Option<&str>| {
            let _ = fs::remove_dir_all(&dest);
            fs::create_dir_all(&dest).unwrap();
            let mut c = if name.starts_with("dracut") {
                let mut c = Command::new("bash");
                c.args([
                    "-c",
                    r#"inst_multiple() { :; }
inst_simple() { mkdir -p "$DESTDIR/etc/sigil" && cp "$1" "$DESTDIR/etc/sigil/boot-signer.pub"; }
inst_hook() { touch "$DESTDIR/hook-installed"; }
moddir=$DESTDIR
. "$1"
install
# dracut does not act on the return value of a module's install function.
touch "$DESTDIR/continued"
exit 0"#,
                    "dracut-test",
                ])
                .arg(&script);
                c
            } else {
                let mut c = Command::new("/bin/sh");
                c.arg(&script);
                c
            };
            c.env("DESTDIR", &dest)
                .env_remove("SIGIL_BOOT_ALLOW_UNPINNED");
            if let Some(v) = over {
                c.env("SIGIL_BOOT_ALLOW_UNPINNED", v);
            }
            c.output().unwrap()
        };

        let _ = fs::remove_file(&config);
        for over in [None, Some("0"), Some("yes")] {
            let o = run(over);
            let t = text(&o);
            assert!(!o.status.success(), "{name} {over:?}: {t}");
            assert!(t.contains("emergency shell"), "{name}: {t}");
            assert!(t.contains("sigil identity export-public"), "{name}: {t}");
            assert!(t.contains("SIGIL_BOOT_ALLOW_UNPINNED=1"), "{name}: {t}");
            assert!(!dest.join("etc/sigil/boot-signer.pub").exists());
            assert!(!dest.join("continued").exists(), "{name}: {t}");
        }

        fs::copy(dir.join("signer.sgk.pub"), &config).unwrap();
        let o = run(None);
        let t = text(&o);
        assert!(o.status.success(), "{name}: {t}");
        assert!(!t.contains("emergency shell"), "{name}: {t}");
        assert_eq!(
            fs::read(dest.join("etc/sigil/boot-signer.pub")).unwrap(),
            fs::read(dir.join("signer.sgk.pub")).unwrap(),
            "{name}"
        );

        fs::remove_file(&config).unwrap();
        let o = run(Some("1"));
        let t = text(&o);
        assert!(o.status.success(), "{name}: {t}");
        assert!(t.contains("emergency shell"), "{name}: {t}");
        assert!(t.contains("SIGIL_BOOT_ALLOW_UNPINNED=1"), "{name}: {t}");
        assert!(!dest.join("etc/sigil/boot-signer.pub").exists());

        // A private key must never be copied, even with the override.
        fs::copy(dir.join("signer.sgk"), &config).unwrap();
        let o = run(Some("1"));
        assert!(!o.status.success(), "{name}: {}", text(&o));
        assert!(!dest.join("etc/sigil/boot-signer.pub").exists());
        fs::remove_file(&config).unwrap();
    }
}

#[test]
fn export_public_writes_only_the_public_key_and_never_overwrites() {
    let d = common::scratch("export-public");
    let dir = d.path();
    assert!(sigil(dir, &["keygen", "-o", "signer.sgk"]).status.success());
    let expected = fs::read(dir.join("signer.sgk.pub")).unwrap();
    let secret = fs::read(dir.join("signer.sgk")).unwrap();
    for (input, output) in [
        ("signer.sgk", "from-secret.pub"),
        ("signer.sgk.pub", "from-public.pub"),
    ] {
        let o = sigil(dir, &["identity", "export-public", input, "-o", output]);
        assert!(o.status.success(), "{input}: {}", text(&o));
        let got = fs::read(dir.join(output)).unwrap();
        assert_eq!(got, expected);
        assert_ne!(got, secret);
    }
    let o = sigil(
        dir,
        &[
            "identity",
            "export-public",
            "signer.sgk",
            "-o",
            "signer.sgk",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(dir.join("signer.sgk")).unwrap(), secret);
}
