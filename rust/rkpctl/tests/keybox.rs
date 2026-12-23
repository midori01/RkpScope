#[path = "../../core/tests/der/mod.rs"]
mod der;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PRIVATE_KEY: &str = "-----BEGIN EC PRIVATE KEY-----\n AA AA\n-----END EC PRIVATE KEY-----\n";
const UNCLOSED_KEY: &str = "malformed XML (unclosed Key)";
const UNCLOSED_KEYBOX: &str = "malformed XML (unclosed Keybox)";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path.into_os_string().into_string().unwrap()
    }
}

fn rkpctl(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rkpctl")).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

fn cert(serial: &[u8]) -> String {
    der::pem(&der::cert(serial, None))
}

fn key(certs: &str) -> String {
    format!("<Key algorithm=\"ecdsa\">{PRIVATE_KEY}{certs}</Key>")
}

fn keybox(id: &str, keys: &str) -> String {
    format!("<Keybox DeviceID=\"{id}\">{keys}</Keybox>")
}

fn root(body: &str) -> String {
    format!("<AndroidAttestation>{body}</AndroidAttestation>")
}

#[test]
fn inspect_reads_keys_and_names() {
    let dir = Dir::new("inspect");
    let good = key(&(cert(b"\x01\xab") + &cert(b"\x00") + &cert(b"\xff")));
    let commented = format!("<!-- {} -->", keybox("commented", &good));
    let empty = "<Keybox DeviceID=\"empty\"><Key algorithm=\"rsa\" /></Keybox><Keybox/>";
    let decoy = format!("<Keybox note='x DeviceID=\"no\"' DeviceID='real'>{}</Keybox >", good.replace("</Key>", "</Key >"));
    let path = dir.file("good.xml", &root(&(commented + empty + &decoy + &keybox("second", &good))));
    let (code, out) = rkpctl(&["inspect", &path]);
    assert_eq!(code, 0);
    for want in [
        "\"ok\":true,\"error\":null,\"device_id\":\"real\"",
        "\"device_id\":\"second\"",
        "{\"subject\":\"CN=Test\",\"issuer\":\"TITLE=TEE,SERIALNUMBER=49a2\",\"serial\":\"1ab\",\"not_before\":1767225600,\"not_after\":1798761600}",
        "\"serial\":\"0\"",
        "\"serial\":\"-1\"",
        "\"chain_not_after\":1798761600,\"chain_not_before\":1767225600",
    ] {
        assert!(out.contains(want), "{want} not in {out}");
    }
    assert!(!out.contains("commented") && !out.contains("empty"), "{out}");
}

#[test]
fn inspect_reports_broken_files() {
    let dir = Dir::new("broken");
    let good = key(&cert(b"\x01"));
    let open_key = good.replace("</Key>", "");
    for (name, want, xml) in [
        ("only key open", UNCLOSED_KEY, root(&keybox("a", &open_key))),
        ("first key open", UNCLOSED_KEY, root(&keybox("a", &(open_key.clone() + &good)))),
        ("second key open", UNCLOSED_KEY, root(&keybox("a", &(good.clone() + &open_key)))),
        ("second keybox open", UNCLOSED_KEYBOX, root(&(keybox("a", &good) + "<Keybox>" + &good))),
        ("nested keybox", UNCLOSED_KEYBOX, root(&format!("<Keybox>{}", keybox("a", &good)))),
        ("endless tag", UNCLOSED_KEYBOX, "<Keybox ".repeat(50_000)),
        ("too big", "file exceeds 512 KB", "A".repeat(512 * 1024 + 1)),
        ("no keys", "no keys found", root(&keybox("a", ""))),
        ("bad base64", "invalid base64 in certificate PEM", good.replace("CERTIFICATE-----\nM", "CERTIFICATE-----\n!")),
    ] {
        let xml = if name == "bad base64" { root(&keybox("a", &xml)) } else { xml };
        let (code, out) = rkpctl(&["inspect", &dir.file("broken.xml", &xml)]);
        assert_eq!(code, 0, "{name}");
        assert!(out.contains(&format!("\"ok\":false,\"error\":\"{want}\"")), "{name}: {out}");
    }
}

#[test]
fn revocation_matches_serials() {
    let dir = Dir::new("revocation");
    let remote = dir.file("remote.xml", &root(&keybox("a", &key(&(cert(b"\x01\xab") + &cert(b"\x02"))))));
    let local = dir.file("local.xml", &root(&keybox("strongbox-local", &key(&cert(b"\x01\xab")))));
    let odd = dir.file("odd.xml", &root(&keybox("a", &key(&(cert(b"\x00") + &cert(b"\xff"))))));
    let broken = dir.file("broken.xml", "<Keybox>");
    let list = "list=".to_string()
        + &dir.file(
            "list.json",
            r#"{"x":"{","entries":{"0001AB":{"n":[true,null,-1.5e3],"status":"REVOKED","reason":"KEY_\u0043OMPROMISE"},"0":{"status":"REVOKED"}}}"#,
        );
    let check = |args: &[&str]| rkpctl(&[&["revocation"], args].concat());

    let (code, out) = check(&[&list, &remote, &local, &odd, &broken]);
    assert_eq!(code, 0);
    assert!(out.contains("\"checked\":2,\"skipped_local\":1,\"unsupported\":2,\"matches\":[{"), "{out}");
    assert!(out.contains("\"serial\":\"1ab\",\"status\":\"REVOKED\",\"reason\":\"KEY_COMPROMISE\"}],\"errors\":[{"), "{out}");
    assert!(out.contains(UNCLOSED_KEYBOX), "{out}");

    // The list is only needed when there is something to look up.
    assert_eq!(check(&["scan", &remote]), (3, String::new()));
    assert_eq!(check(&["scan", &local, &odd]).0, 0);
    assert_eq!(check(&["scan", &odd]).0, 1);
    assert_eq!(check(&["scan", &broken]).0, 1);
    let (code, out) = check(&["error=no network", &remote]);
    assert!(code == 1 && out.starts_with("{\"ok\":false,\"error\":\"no network\""), "{out}");
}

#[test]
fn odd_status_lists_are_refused() {
    let dir = Dir::new("lists");
    let remote = dir.file("remote.xml", &root(&keybox("a", &key(&cert(b"\x01")))));
    let deep = format!("{{\"entries\":{{\"a\":{}1{}}}}}", "[".repeat(31), "]".repeat(31));
    for list in [
        "",
        "{}",
        "{\"entries\":{}} x",
        r#"{"entries":[]}"#,
        r#"{"entries":{},"entries":{}}"#,
        r#"{"entries":{"01":"REVOKED"}}"#,
        r#"{"entries":{"01":{"status":123}}}"#,
        r#"{"entries":{"01":{"status":"REVOKED","reason":null}}}"#,
        r#"{"entries":{"01":{"status":"REVOKED"},"0001":{"status":"SUSPENDED"}}}"#,
        r#"{"entries":{"ab":{"status":"REVOKED"},"AB":{"status":"SUSPENDED"}}}"#,
        &deep,
    ] {
        let arg = format!("list={}", dir.file("list.json", list));
        let (code, out) = rkpctl(&["revocation", &arg, &remote]);
        assert!(code == 1 && out.starts_with("{\"ok\":false"), "{list}: {out}");
    }
}

#[test]
fn wellformed_keyboxes() {
    let dir = Dir::new("wellformed");
    let good = root(&keybox("a", &key(&cert(b"\x01"))));
    let pem = cert(b"\x01");
    let empty_pem = "-----BEGIN CERTIFICATE----- \n\t-----END CERTIFICATE-----";
    for (name, want, xml) in [
        ("plain", 0, good.clone()),
        ("single quotes", 0, good.replace('"', "'")),
        ("commented out", 1, format!("<!-- {good} -->")),
        ("truncated", 1, good[..good.len() / 2].into()),
        ("self-closing key", 1, good.replace("\"ecdsa\">", "\"ecdsa\"/>").replace("</Key>", "")),
        ("algorithm in another attribute", 1, good.replace("algorithm=\"ecdsa\"", "note='algorithm=\"ecdsa\"'")),
        ("empty certificate", 1, good.replace(&pem, empty_pem)),
        ("empty second certificate", 1, good.replace(&pem, &format!("{pem}{empty_pem}"))),
        ("empty private key", 1, good.replace("AA AA", " ")),
        ("no private key", 1, good.replace(PRIVATE_KEY, "")),
    ] {
        assert_eq!(rkpctl(&["keybox-wellformed", &dir.file("kb.xml", &xml)]).0, want, "{name}");
    }
}

#[test]
fn local_keyboxes() {
    let dir = Dir::new("local");
    let key = key(&cert(b"\x01"));
    let (local, other) = (keybox("strongbox-local", &key), keybox("other", &key));
    for (name, want, xml) in [
        ("local", 0, local.clone()),
        ("single quotes", 0, local.replace('"', "'")),
        ("after an empty one", 0, keybox("other", "") + &local),
        ("other", 1, other.clone()),
        ("commented out", 1, format!("<!-- {local} -->{other}")),
        ("mixed", 1, local + &other),
        ("placeholder", 1, "<Keybox DeviceID=\"strongbox-local\" />".into()),
        ("without keys", 1, keybox("strongbox-local", "<Key algorithm=\"ecdsa\" />") + &other),
    ] {
        assert_eq!(rkpctl(&["keybox-local", &dir.file("kb.xml", &root(&xml))]).0, want, "{name}");
    }
}

#[test]
fn inspect_ok_needs_this_path_and_keys() {
    for (want, output) in [
        (0, r#"{"files":[{"path":"/k","ok":true,"keys":[{}]}]}"#),
        (1, r#"{"files":[{"path":"/other","ok":true,"keys":[{}]}]}"#),
        (1, r#"{"files":[{"path":"/k","ok":true,"keys":[]}]}"#),
        (1, r#"{"files":[{"path":"/k","ok":false,"error":"\"ok\":true,\"keys\":[{}]","keys":[]}]}"#),
        (1, ""),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rkpctl"))
            .args(["inspect-ok", "/k"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), output.as_bytes()).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(want), "{output}");
    }
}
