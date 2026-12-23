mod der;

use der::{cert, pem, tlv};
use rkp_core::cert::{keybox_rkp, Rkp, PROVISIONING_INFO};
use rkp_core::omk_config::{edit, read};
use rkp_core::scope::Scope;

const PROCESSES: [&str; 5] = ["com.a", "com.a:bg", "com.b", "com.c", "com.ab"];

fn routes(scope: Scope) -> String {
    PROCESSES.iter().map(|p| if scope.contains(p.as_bytes()) { '1' } else { '0' }).collect()
}

#[test]
fn omk_scope() {
    for (want, config, injector) in [
        ("11000", "[main]\nbackend = \"injector\"\n", "scoop = [\"com.a\"]\n"),
        ("11111", "[main]\nbackend = 'replace' # all\n", "scoop = []\n"),
        ("11111", "main.backend = \"replace\"\n", ""),
        ("11111", "[main]\n\"backend\" = \"replace\"\n", ""),
        ("11000", "[main]\nbackend = \"replace\"\nbackend = \"injector\"\n", "scoop = [\"com.a\"]\n"),
        ("11000", "[other]\nbackend = \"replace\"\n", "scoop = [\"com.a\"]\n"),
        ("11110", "", "scoop = [\n  \"com.a\", # old]\n  # \"com.ab\",\n  \"com.b\",\n  'com.c'\n]\n"),
        ("11000", "", "\u{feff}scoop = [\r\n  \"com.a\",\r\n]\r\n"),
        ("00000", "", "scoop = [\"com.a\"]\n[main]\nenabled = false # off\n"),
        ("00000", "", "scoop = [\"com.a\"]\nmain.enabled = false\n"),
        ("00000", "", "scoop = [\"com.a\"]\n[\"main\"]\n'enabled' = false\n"),
        ("11000", "", "scoop = [\"com.a\", \"com.b\"]\n[filter]\ndeny_packages = [\"com.b\"]\n"),
        ("10000", "", "scoop = [\"com.a\"]\n[filter]\ndeny_packages = [\"com.a:bg\"]\n"),
        ("11011", "", "scoop = []\n[filter]\nenabled = false\ndeny_packages = [\"com.b\"]\n"),
        ("00000", "", "[main]\nscoop = [\"com.a\"]\n"),
        ("11000", "", "\"scoop\" = [\"com.a\""),
        ("00000", "", ""),
    ] {
        let scope = Scope::omk(Some(config.as_bytes()), Some(injector.as_bytes()));
        assert_eq!(routes(scope), want, "{config}{injector}");
    }
    assert_eq!(Scope::omk(Some(b""), None), Scope::None);
}

#[test]
fn target_list() {
    for (want, text) in [
        ("11000", "com.a\n"),
        ("11110", "com.a!\ncom.b?\n  com.c ! # note\n"),
        ("11000", "[keybox.xml]\ncom.a\n#com.b\n\n"),
        ("11110", "com.a\r\ncom.b\r\ncom.c"),
    ] {
        assert_eq!(routes(Scope::target_list(text.as_bytes())), want, "{text}");
    }
}

#[test]
fn manufacturer_edits_keep_other_bytes() {
    // input, value, count, after setting OPPO, after removal
    for (input, first, count, set, removed) in [
        ("[device]\n manufacturer=\"Goo#gle\"  # c\n", Some("Goo#gle"), 1, Some("[device]\n manufacturer=\"OPPO\"  # c\n"), "[device]\n"),
        ("[device]\nmanufacturer = Google # c\n", Some("Google"), 1, Some("[device]\nmanufacturer = \"OPPO\" # c\n"), "[device]\n"),
        ("[device]\n  'manufacturer' = 'Google'\n", Some("Google"), 1, Some("[device]\n  'manufacturer' = \"OPPO\"\n"), "[device]\n"),
        ("[device]\r\nmanufacturer = \"Google\"\r\nx = 1\r\n", Some("Google"), 1, Some("[device]\r\nmanufacturer = \"OPPO\"\r\nx = 1\r\n"), "[device]\r\nx = 1\r\n"),
        ("[device]\r\nmanufacturer = \"Google\"", Some("Google"), 1, Some("[device]\r\nmanufacturer = \"OPPO\""), "[device]"),
        ("[device]\nx = 1", None, 0, Some("[device]\nx = 1\nmanufacturer = \"OPPO\""), "[device]\nx = 1"),
        ("\u{feff}[ device ] # d\r\nx = 1\r\n[z]\r\n", None, 0, Some("\u{feff}[ device ] # d\r\nx = 1\r\nmanufacturer = \"OPPO\"\r\n[z]\r\n"), "\u{feff}[ device ] # d\r\nx = 1\r\n[z]\r\n"),
        ("[device]\nmanufacturer = \"a\\\\\\\"b\" # c\n", Some("a\\\\\\"), 1, Some("[device]\nmanufacturer = \"OPPO\" # c\n"), "[device]\n"),
        ("[device]\nt = [\"a[b\", 'c[d', [1, 2]] # [\nmanufacturer = \"Google\"\n", Some("Google"), 1, Some("[device]\nt = [\"a[b\", 'c[d', [1, 2]] # [\nmanufacturer = \"OPPO\"\n"), "[device]\nt = [\"a[b\", 'c[d', [1, 2]] # [\n"),
        ("[other]\nmanufacturer = \"Google\"\n", None, 0, None, "[other]\nmanufacturer = \"Google\"\n"),
    ] {
        let found = read(input.as_bytes()).unwrap();
        assert_eq!((found.first.as_deref(), found.count), (first.map(str::as_bytes), count), "{input}");
        assert_eq!(edit(input.as_bytes(), Some(b"OPPO")).ok().as_deref(), set.map(str::as_bytes), "{input}");
        assert_eq!(edit(input.as_bytes(), None).unwrap(), removed.as_bytes(), "{input}");
    }
    let twice = b"[device]\nmanufacturer = 'Google'\n\"manufacturer\" = 1\n";
    assert_eq!(read(twice).unwrap().count, 2);
    assert_eq!(edit(twice, None).unwrap(), b"[device]\n");
}

#[test]
fn multiline_values_in_device_are_refused() {
    for value in ["[\n1]", "[[1, 2],\n3]", "[\"a]b\", 'c]d', # ]\n1]", "'''\n'''", "\"\"\"\n\"\"\""] {
        let config = format!("[device]\na = {value}\nmanufacturer = \"Google\"\n");
        assert!(read(config.as_bytes()).is_err(), "{config}");
        assert!(edit(config.as_bytes(), Some(b"OPPO")).is_err(), "{config}");
        assert!(edit(config.as_bytes(), None).is_err(), "{config}");
        let elsewhere = format!("[other]\na = {value}\n[device]\nmanufacturer = \"Google\"\n");
        assert_eq!(read(elsewhere.as_bytes()).unwrap().count, 1, "{elsewhere}");
    }
}

#[test]
fn rkp_manufacturer() {
    let oid = tlv(6, PROVISIONING_INFO);
    let ext = |cbor: &[u8]| cert(b"\x01", Some(&[oid.clone(), tlv(4, cbor)].concat()));
    let xiaomi = b"\xa2\x01\x18\x7b\x03\x66Xiaomi";
    let found = || Rkp::Manufacturer(b"Xiaomi".to_vec());
    let long = [b"\xa1\x03\x78\x28".as_slice(), &[b'M'; 40]].concat();
    for (name, want, xml) in [
        ("plain", found(), pem(&ext(xiaomi))),
        ("crlf", found(), pem(&ext(xiaomi)).replace('\n', "\r\n")),
        ("nested octets", found(), pem(&ext(&tlv(4, xiaomi)))),
        ("critical", found(), pem(&cert(b"\x01", Some(&[oid.clone(), tlv(1, b"\xff"), tlv(4, xiaomi)].concat())))),
        ("later certificate", found(), pem(&cert(b"\x01", None)) + &pem(&ext(b"\xa0")) + &pem(&ext(xiaomi))),
        ("mixed keys", found(), pem(&ext(b"\xa3\x61k\x82\x01\xa1\x02\xf5\x20\x42ab\x03\x66Xiaomi"))),
        ("long text", Rkp::Manufacturer(vec![b'M'; 40]), pem(&ext(&long))),
        ("no key 3", Rkp::NoManufacturer, pem(&ext(b"\xa1\x01\x18\x20"))),
        ("key 3 not text", Rkp::NoManufacturer, pem(&ext(b"\xa1\x03\x01"))),
        ("truncated cbor", Rkp::NoManufacturer, pem(&ext(b"\xa1\x03\x66Xi"))),
        ("no extensions", Rkp::Absent, pem(&cert(b"\x01", None))),
        ("oid outside extensions", Rkp::Absent, pem(&tlv(0x30, &tlv(0x30, &[tlv(2, b"\x01"), tlv(0x30, &oid)].concat())))),
        ("truncated der", Rkp::Absent, pem(&ext(xiaomi)[..60])),
        ("unterminated pem", Rkp::Absent, pem(&ext(xiaomi)).replace("-----END", "")),
        ("garbage", Rkp::Absent, "-----BEGIN CERTIFICATE-----@@@@-----END CERTIFICATE-----".into()),
    ] {
        assert_eq!(keybox_rkp(xml.as_bytes()), want, "{name}");
    }
}
