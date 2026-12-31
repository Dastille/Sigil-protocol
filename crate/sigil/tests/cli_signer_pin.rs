//! CLI: a detached `.sig` carries the signer's public key, so a signature that checks out
//! only proves the file matches the key written beside it. Without a trusted key
//! (`--signer`) an intact signature is reported as NOT trusted and exits 8. With
//! `--signer`, the signer must be that key.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run sigil")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

/// Ed25519 public key hex of an identity, from `identity info --json`.
fn pubkey(dir: &Path, id: &str) -> String {
    let info = ok(dir, &["identity", "info", id, "--json"]);
    info.split("\"ed25519\":\"").nth(1).expect("ed25519 field")[..64].to_string()
}

/// `a.sg1` signed by `alice.sgk`, plus a second identity `mallory.sgk`.
fn fixture(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    let dir = d.path();
    ok(dir, &["keygen", "-o", "alice.sgk"]);
    ok(dir, &["keygen", "-o", "mallory.sgk"]);
    fs::write(dir.join("a.txt"), b"alice's file").unwrap();
    ok(dir, &["seal", "a.txt", "-o", "a.sg1"]);
    ok(dir, &["sign", "a.sg1", "--key", "alice.sgk"]);
    d
}

#[test]
fn attacker_resign_without_pin_is_not_trusted() {
    let d = fixture("pin-attacker");
    let dir = d.path();
    // The attacker replaces the file and signs the replacement with their own key.
    fs::write(dir.join("a.txt"), b"mallory's file").unwrap();
    ok(dir, &["seal", "a.txt", "-o", "a.sg1", "--force"]);
    ok(dir, &["sign", "a.sg1", "--key", "mallory.sgk", "--force"]);
    for cmd in ["verify", "scry"] {
        let o = sigil(dir, &[cmd, "a.sg1"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(8), "{cmd}: {t}");
        assert!(t.contains("NOT trusted"), "{cmd}: {t}");
        assert!(t.contains("anyone could have made it"), "{cmd}: {t}");
        assert!(!t.contains("attestation: good"), "{cmd}: {t}");
    }
}

#[test]
fn correct_pin_passes_as_trusted() {
    let d = fixture("pin-correct");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let o = sigil(dir, &["verify", "a.sg1", "--signer", alice.as_str()]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("signature valid, signer"), "{t}");
    assert!(t.contains("trusted"), "{t}");
    assert!(!t.contains("NOT trusted"), "{t}");
}

#[test]
fn wrong_pin_fails() {
    let d = fixture("pin-wrong");
    let dir = d.path();
    let mallory = pubkey(dir, "mallory.sgk");
    let alice = pubkey(dir, "alice.sgk");
    for cmd in ["verify", "scry"] {
        let o = sigil(dir, &[cmd, "a.sg1", "--signer", &mallory]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(9), "{cmd}: {t}");
        assert!(t.contains("FAILED"), "{t}");
        assert!(t.contains(&alice) && t.contains(&mallory), "{t}");
    }
}

#[test]
fn tampered_body_fails_with_and_without_pin() {
    let d = fixture("pin-tamper");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let mut b = fs::read(dir.join("a.sg1")).unwrap();
    let n = b.len();
    b[n / 2] ^= 0x01;
    fs::write(dir.join("a.sg1"), b).unwrap();
    let o = sigil(dir, &["verify", "a.sg1", "--signer", alice.as_str()]);
    assert!(!o.status.success(), "{}", text(&o));
    let o = sigil(dir, &["verify", "a.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
}

#[test]
fn verify_json_has_signer_and_signer_trusted() {
    let d = fixture("pin-json");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let o = sigil(dir, &["verify", "a.sg1", "--json"]);
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(8), "{t}");
    assert!(t.contains(&format!("\"signer\":\"{alice}\"")), "{t}");
    assert!(t.contains("\"signer_trusted\":false"), "{t}");
    let o = sigil(
        dir,
        &["verify", "a.sg1", "--json", "--signer", alice.as_str()],
    );
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("\"signer_trusted\":true"), "{t}");
}

#[test]
fn boot_refuses_an_untrusted_signer() {
    let d = fixture("pin-boot");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    fs::create_dir(dir.join("usb")).unwrap();
    fs::create_dir(dir.join("usb/live")).unwrap();
    fs::copy(
        dir.join("a.sg1"),
        dir.join("usb/live/filesystem.squashfs.sg1"),
    )
    .unwrap();
    fs::copy(
        dir.join("a.sg1.sig"),
        dir.join("usb/live/filesystem.squashfs.sg1.sig"),
    )
    .unwrap();
    let o = sigil(dir, &["boot", "mend", "usb", "--stage", "stage"]);
    let t = text(&o);
    assert!(
        !o.status.success(),
        "boot must refuse an untrusted signer: {t}"
    );
    assert!(t.contains("NOT trusted"), "{t}");
    let o = sigil(
        dir,
        &[
            "boot",
            "mend",
            "usb",
            "--signer",
            alice.as_str(),
            "--stage",
            "stage",
        ],
    );
    let t = text(&o);
    assert!(!t.contains("NOT trusted"), "matching --signer: {t}");
    assert!(!t.contains("Attest refused"), "matching --signer: {t}");
}

#[test]
fn signed_log_verify_json_is_unchanged() {
    let d = common::scratch("pin-log");
    let dir = d.path();
    ok(dir, &["keygen", "-o", "log.sgk"]);
    ok(dir, &["log", "init", "ev", "--identity", "log.sgk"]);
    fs::write(dir.join("f.txt"), b"daily add").unwrap();
    ok(
        dir,
        &["log", "append", "ev", "f.txt", "--identity", "log.sgk"],
    );
    let o = sigil(dir, &["log", "verify", "ev", "--json"]);
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(t.contains("\"status\":\"healthy\""), "{t}");
    assert!(!t.contains("signer_trusted"), "{t}");
    let key = pubkey(dir, "log.sgk");
    let phrase = "pinned by the log's own manifest (not externally trusted)";
    assert!(t.contains(phrase), "{t}");
    assert!(t.contains("\"signer_source\":\"manifest\""), "{t}");
    assert!(t.contains(&key), "{t}");
    let t = ok(dir, &["log", "verify", "ev"]);
    assert!(t.contains(phrase) && t.contains(&key), "{t}");

    for external in [key.as_str(), "log.sgk.pub"] {
        let o = sigil(
            dir,
            &["log", "verify", "ev", "--json", "--signer", external],
        );
        let t = String::from_utf8_lossy(&o.stdout).into_owned();
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
        assert!(t.contains("\"status\":\"healthy\""), "{t}");
        assert!(t.contains("\"signer_source\":\"external\""), "{t}");
        assert!(t.contains(&key), "{t}");
        assert!(!t.contains(phrase), "{t}");
    }
    let t = ok(dir, &["log", "verify", "ev", "--signer", key.as_str()]);
    assert!(!t.contains(phrase), "{t}");
    assert!(t.contains(&key) && t.contains("--signer"), "{t}");

    ok(dir, &["log", "init", "plain"]);
    let t = String::from_utf8_lossy(&sigil(dir, &["log", "verify", "plain", "--json"]).stdout)
        .into_owned();
    assert!(!t.contains(phrase), "{t}");
}

#[test]
fn pin_given_and_signature_removed_fails() {
    let d = fixture("pin-stripped");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    fs::remove_file(dir.join("a.sg1.sig")).unwrap();
    for cmd in ["verify", "scry"] {
        ok(dir, &[cmd, "a.sg1"]);
        for json in [false, true] {
            let mut args = vec![cmd, "a.sg1", "--signer", alice.as_str()];
            if json {
                args.push("--json");
            }
            let o = sigil(dir, &args);
            let t = text(&o);
            assert!(!o.status.success(), "{args:?}: {t}");
            assert_eq!(o.status.code(), Some(10), "{args:?}: {t}");
            assert!(
                t.contains("no .sig") || t.contains(".sig is missing"),
                "{t}"
            );
        }
    }
    fs::create_dir_all(dir.join("usb/live")).unwrap();
    fs::copy(
        dir.join("a.sg1"),
        dir.join("usb/live/filesystem.squashfs.sg1"),
    )
    .unwrap();
    let o = sigil(
        dir,
        &[
            "boot",
            "mend",
            "usb",
            "--signer",
            alice.as_str(),
            "--stage",
            "stage",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("Attest refused"), "{}", text(&o));
}

#[test]
fn identify_summary_uses_the_same_trust_wording_and_full_key() {
    let d = fixture("pin-identify");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let mallory = pubkey(dir, "mallory.sgk");
    let short = format!("{}…{}", &alice[..8], &alice[56..]);
    for cmd in ["verify", "scry"] {
        let run = |extra: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_sigil"))
                .current_dir(dir)
                .args([cmd, "a.sg1"])
                .args(extra)
                .env("SIGIL_SUMMARY", "1")
                .output()
                .expect("run sigil")
        };
        let o = run(&[]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(8), "{cmd}: {t}");
        let signed = String::from_utf8_lossy(&o.stderr)
            .lines()
            .find(|l| l.starts_with("Signed:"))
            .unwrap_or_default()
            .to_string();
        assert!(
            signed.contains("signature valid for an embedded key that is NOT trusted"),
            "{t}"
        );
        assert!(signed.contains(&alice), "{t}");
        assert!(!t.contains(&short), "{t}");
        assert!(!String::from_utf8_lossy(&o.stdout)
            .to_lowercase()
            .contains("attestation: good"));

        let o = run(&["--json"]);
        let j = String::from_utf8_lossy(&o.stdout).into_owned();
        assert_eq!(o.status.code(), Some(8), "{j}");
        assert!(
            j.contains(&format!(
                "\"signed\":\"valid\",\"signer\":\"{alice}\",\"signer_trusted\":false"
            )),
            "{j}"
        );

        let o = run(&["--signer", alice.as_str()]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(0), "{cmd}: {t}");
        let signed = String::from_utf8_lossy(&o.stderr)
            .lines()
            .find(|l| l.starts_with("Signed:"))
            .unwrap_or_default()
            .to_string();
        assert!(
            signed.contains(&format!("signature valid, signer {alice} trusted")),
            "{t}"
        );

        let o = run(&["--signer", mallory.as_str(), "--json"]);
        assert_eq!(o.status.code(), Some(9), "{}", text(&o));
    }
    let a = sigil::identify::about(&dir.join("a.sg1")).unwrap();
    let rendered = sigil::identify::render(&a);
    assert!(
        rendered.contains("NOT trusted") && rendered.contains(&alice),
        "{rendered}"
    );
    let j = sigil::identify::to_json(&a);
    assert!(j.contains("\"signer_trusted\":false"), "{j}");
}

#[test]
fn each_signature_failure_has_its_own_exit_code() {
    let d = fixture("pin-codes");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let mallory = pubkey(dir, "mallory.sgk");
    for cmd in ["verify", "scry"] {
        assert_eq!(
            sigil(dir, &[cmd, "a.sg1", "--signer", &alice])
                .status
                .code(),
            Some(0)
        );
        assert_eq!(sigil(dir, &[cmd, "a.sg1"]).status.code(), Some(8));
        assert_eq!(
            sigil(dir, &[cmd, "a.sg1", "--signer", &mallory])
                .status
                .code(),
            Some(9)
        );
    }
    let original = fs::read(dir.join("a.sg1.sig")).unwrap();
    let mut changed = original.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    for bad in [changed, b"not a signature".to_vec()] {
        fs::write(dir.join("a.sg1.sig"), bad).unwrap();
        for cmd in ["verify", "scry"] {
            let o = sigil(dir, &[cmd, "a.sg1"]);
            assert_eq!(o.status.code(), Some(1), "{cmd}: {}", text(&o));
            let o = sigil(dir, &[cmd, "a.sg1", "--signer", &alice]);
            assert_eq!(o.status.code(), Some(1), "{cmd}: {}", text(&o));
        }
    }
    let help = ok(dir, &["--help"]);
    for code in ["8 ", "9 ", "10 "] {
        assert!(help.contains(code), "help lacks exit {code}: {help}");
    }
}

#[test]
fn signer_sgk_uses_only_the_public_half_and_never_prints_secrets() {
    let d = fixture("pin-secret");
    let dir = d.path();
    fs::create_dir_all(dir.join("usb/live")).unwrap();
    fs::copy(
        dir.join("a.sg1"),
        dir.join("usb/live/filesystem.squashfs.sg1"),
    )
    .unwrap();
    fs::copy(
        dir.join("a.sg1.sig"),
        dir.join("usb/live/filesystem.squashfs.sg1.sig"),
    )
    .unwrap();
    ok(dir, &["log", "init", "ev", "--identity", "alice.sgk"]);

    let mut secrets: Vec<Vec<u8>> = Vec::new();
    for name in ["alice.sgk", "mallory.sgk"] {
        let id = sigil::Identity::load(&dir.join(name)).unwrap();
        secrets.push(fs::read(dir.join(name)).unwrap());
        secrets.push(id.master.to_vec());
        secrets.push(id.x25519_sk.to_vec());
        secrets.push(id.ed25519_seed.to_vec());
        let hex = hex::encode(id.master);
        secrets.push(format!("{hex:?}").into_bytes());
    }

    // A truncated identity must fail without printing what remains of it.
    let alice_bytes = fs::read(dir.join("alice.sgk")).unwrap();
    fs::write(
        dir.join("broken.sgk"),
        &alice_bytes[..alice_bytes.len() - 1],
    )
    .unwrap();

    let cases: Vec<(Vec<&str>, Option<i32>)> = vec![
        (vec!["verify", "a.sg1", "--signer", "alice.sgk"], Some(0)),
        (
            vec!["verify", "a.sg1", "--json", "--signer", "alice.sgk"],
            Some(0),
        ),
        (vec!["scry", "a.sg1", "--signer", "alice.sgk"], Some(0)),
        (
            vec!["scry", "a.sg1", "--json", "--signer", "alice.sgk.pub"],
            Some(0),
        ),
        (
            vec!["verify", "a.sg1", "--json", "--signer", "mallory.sgk"],
            Some(9),
        ),
        (vec!["verify", "a.sg1", "--signer", "broken.sgk"], None),
        (
            vec![
                "boot",
                "mend",
                "usb",
                "--stage",
                "stage",
                "--signer",
                "alice.sgk",
            ],
            None,
        ),
        (
            vec!["log", "verify", "ev", "--json", "--signer", "alice.sgk"],
            Some(0),
        ),
    ];
    let contains = |hay: &[u8], needle: &[u8]| {
        !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
    };
    for (args, expected) in cases {
        let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
            .current_dir(dir)
            .args(&args)
            .env("SIGIL_SUMMARY", "1")
            .output()
            .expect("run sigil");
        if let Some(code) = expected {
            assert_eq!(o.status.code(), Some(code), "{args:?}: {}", text(&o));
        }
        if args.contains(&"broken.sgk") {
            assert!(!o.status.success());
        }
        for stream in [&o.stdout, &o.stderr] {
            let lower = String::from_utf8_lossy(stream).to_lowercase();
            for s in &secrets {
                if s.iter().all(|b| *b == 0) {
                    continue;
                }
                let variants = [hex::encode(s), format!("{:?}", s), format!("{:?}", &s[1..])];
                assert!(!contains(stream, s), "{args:?}: raw secret bytes in output");
                for v in &variants {
                    assert!(
                        !lower.contains(&v.to_lowercase()),
                        "{args:?}: secret representation in output"
                    );
                }
            }
        }
    }
    let id = sigil::Identity::load(&dir.join("alice.sgk")).unwrap();
    let raw_master = hex::encode(id.master);
    // The master seed itself is not accepted as a public key by derivation: --signer
    // treats 64-hex input only as a public key.
    let o = sigil(dir, &["verify", "a.sg1", "--signer", &raw_master]);
    assert_ne!(o.status.code(), Some(0));

    fs::remove_file(dir.join("a.sg1.sig")).unwrap();
    let o = sigil(dir, &["verify", "a.sg1", "--json", "--signer", "alice.sgk"]);
    assert!(!o.status.success());
    assert!(!text(&o).contains(&raw_master));
    assert!(!text(&o).contains(&hex::encode(id.ed25519_seed)));
}

#[test]
fn boot_signer_refusals_have_distinct_exit_codes() {
    let d = fixture("pin-boot-codes");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let mallory = pubkey(dir, "mallory.sgk");
    fs::create_dir_all(dir.join("usb/live")).unwrap();
    fs::copy(
        dir.join("a.sg1"),
        dir.join("usb/live/filesystem.squashfs.sg1"),
    )
    .unwrap();
    fs::copy(
        dir.join("a.sg1.sig"),
        dir.join("usb/live/filesystem.squashfs.sg1.sig"),
    )
    .unwrap();
    let boot = |pin: Option<&str>| {
        let mut args = vec!["boot", "mend", "usb", "--stage", "stage"];
        if let Some(p) = pin {
            args.extend(["--signer", p]);
        }
        sigil(dir, &args)
    };
    assert_eq!(boot(None).status.code(), Some(8));
    assert_eq!(boot(Some(&mallory)).status.code(), Some(9));
    let good = boot(Some(&alice));
    assert!(good.status.success(), "{}", text(&good));

    let mut b = fs::read(dir.join("usb/live/filesystem.squashfs.sg1.sig")).unwrap();
    let n = b.len();
    b[n - 1] ^= 1;
    fs::write(dir.join("usb/live/filesystem.squashfs.sg1.sig"), b).unwrap();
    let o = boot(Some(&alice));
    assert_eq!(o.status.code(), Some(11), "{}", text(&o));

    fs::remove_file(dir.join("usb/live/filesystem.squashfs.sg1.sig")).unwrap();
    let o = boot(None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = boot(Some(&alice));
    assert_eq!(o.status.code(), Some(10), "{}", text(&o));
}

#[cfg(unix)]
#[test]
fn boot_hooks_pass_configured_signer_and_report_untrusted_signer() {
    use std::os::unix::fs::PermissionsExt;
    let d = common::scratch("pin-boot-hooks");
    let dir = d.path();
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let write_exec = |p: &Path, body: &str| {
        fs::write(p, body).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_exec(
        &bin.join("sigil"),
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOOK_ARGS\"\nexit \"$HOOK_EXIT\"\n",
    );
    write_exec(
        &bin.join("stop"),
        "#!/bin/sh\necho \"stopped: $*\"\nexit 77\n",
    );
    let config = dir.join("boot-signer.pub");
    let args_file = dir.join("args");
    for hook in ["dracut-mend.sh", "init-premount.sh", "live-premount.sh"] {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("boot")
            .join(hook);
        let mut body = fs::read_to_string(src).unwrap();
        let root = dir.display().to_string();
        body = body
            .replace("/etc/sigil/boot-signer.pub", &config.display().to_string())
            .replace("/run/sigil", &format!("{root}/run"))
            .replace("/scripts/functions", &format!("{root}/no-functions"))
            .replace("exec /bin/sh", "exec stop");
        // Do not look at media mounted on the machine running the tests.
        for medium in [
            "/lib/live/mount/medium",
            "/run/live/medium",
            "/run/initramfs/live",
            "/cdrom",
        ] {
            body = body.replace(medium, &format!("{root}/absent-medium"));
        }
        body = format!(
            "emergency_shell() {{ echo emergency; exit 77; }}\npanic() {{ echo \"panic: $*\"; }}\n{}",
            body.lines().skip(1).collect::<Vec<_>>().join("\n")
        );
        let copy = dir.join(hook);
        fs::write(&copy, body).unwrap();
        let run = |code: i32| {
            let _ = fs::remove_file(&args_file);
            Command::new("/bin/sh")
                .arg(&copy)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env_remove("SIGIL_MEDIUM")
                .env("HOOK_ARGS", &args_file)
                .env("HOOK_EXIT", code.to_string())
                .output()
                .unwrap()
        };
        let _ = fs::remove_file(&config);
        let o = run(0);
        assert!(o.status.success(), "{hook}: {}", text(&o));
        let args = fs::read_to_string(&args_file).unwrap();
        assert!(!args.contains("--signer"), "{hook}: {args}");

        fs::write(&config, "configured").unwrap();
        let o = run(0);
        assert!(o.status.success(), "{hook}: {}", text(&o));
        let args = fs::read_to_string(&args_file).unwrap();
        assert!(
            args.contains(&format!("--signer\n{}\n", config.display())),
            "{hook}: {args}"
        );

        for code in [8, 9, 10, 11] {
            let o = run(code);
            let t = text(&o);
            assert_eq!(o.status.code(), Some(77), "{hook} exit {code}: {t}");
            assert!(t.contains("not trusted"), "{hook} exit {code}: {t}");
            assert!(
                t.contains(&config.display().to_string()),
                "{hook} exit {code}: {t}"
            );
            assert!(!t.contains("too damaged"), "{hook} exit {code}: {t}");
        }
        let o = run(2);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(77), "{hook}: {t}");
        assert!(t.contains("too damaged"), "{hook}: {t}");
    }
}
