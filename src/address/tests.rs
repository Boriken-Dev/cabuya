use super::*;

fn kind(text: &str) -> AddressError {
    Address::parse(text).unwrap_err()
}

#[test]
fn a_scheme_is_told_apart_from_one_nobody_knows_and_one_not_built() {
    assert_eq!(
        kind("host:22"),
        AddressError::Malformed(String::new()).or_scheme("host")
    );
    assert_eq!(kind("just words"), AddressError::NoScheme);
    assert_eq!(kind(""), AddressError::NoScheme);
    assert_eq!(
        kind("ssh://host"),
        AddressError::UnknownScheme("ssh".to_owned())
    );
    for carrier in Carrier::ALL {
        if !carrier.is_built() {
            let text = match carrier {
                Carrier::WebSocket => "ws://host:1".to_owned(),
                other => format!("{other}://host:1"),
            };
            assert_eq!(kind(&text), AddressError::NotBuilt(carrier));
        }
    }
}

impl AddressError {
    /// `host:22` reads as a text of the scheme `host`.
    fn or_scheme(self, scheme: &str) -> Self {
        Self::UnknownScheme(scheme.to_owned())
    }
}

#[test]
fn the_default_carriers_open_no_device_and_start_no_program() {
    let taken = Carriers::default();
    assert!(taken.has(Carrier::Tcp) && taken.has(Carrier::WebTransport));
    assert!(!taken.has(Carrier::Serial) && !taken.has(Carrier::Stdio));
    assert!(taken.and(Carrier::Stdio).has(Carrier::Stdio));
    assert!(
        Carrier::ALL
            .iter()
            .all(|carrier| !Carriers::NONE.has(*carrier))
    );
}

#[cfg(feature = "tcp")]
#[test]
fn a_tcp_address_has_a_host_and_a_port_and_nothing_else() {
    for (text, host, port) in [
        ("tcp://host.example:7", "host.example", 7),
        ("TCP://127.0.0.1:0", "127.0.0.1", 0),
        ("tcp://[::1]:80", "::1", 80),
    ] {
        let address = Address::parse(text).unwrap();
        assert!(
            address.place
                == Place::Tcp {
                    host: host.to_owned(),
                    port
                },
            "{text}"
        );
        assert_eq!(address.to_string().to_lowercase(), text.to_lowercase());
        assert_eq!(address.carrier(), Carrier::Tcp);
    }
    assert_eq!(kind("tcp://host"), AddressError::NoPort);
    assert_eq!(kind("tcp://host:1/path"), AddressError::Extra("path"));
    assert_eq!(kind("tcp://host:1?a=b"), AddressError::Extra("query (`?`)"));
    assert_eq!(
        kind("tcp://host:1#a"),
        AddressError::Extra("fragment (`#`)")
    );
    assert!(matches!(
        kind("tcp://host:99999"),
        AddressError::Malformed(_)
    ));
}

#[cfg(feature = "tcp")]
#[test]
fn a_password_is_refused_and_never_repeated() {
    let error = kind("tcp://me:hunter2@host:1");
    assert_eq!(error, AddressError::Credentials);
    for text in [
        "tcp://me:hunter2@host:x",
        "tcp://me:hunter2@:1",
        "tcp://hunter2@host",
    ] {
        let error = kind(text);
        assert!(
            !format!("{error} {error:?}").contains("hunter2"),
            "{error:?}"
        );
    }
}

#[cfg(feature = "pipe")]
#[test]
fn a_pipe_is_a_name_or_a_path() {
    let place = |text: &str| Address::parse(text).unwrap().place;
    assert!(place("pipe://door") == Place::PipeNamed("door".to_owned()));
    assert!(place("pipe:///run/user/7/door") == Place::PipeAt("/run/user/7/door".to_owned()));
    assert!(place("unix:///run/door") == Place::PipeAt("/run/door".to_owned()));
    assert!(place(r"pipe://\\.\pipe\door") == Place::PipeAt(r"\\.\pipe\door".to_owned()));
    assert!(Address::parse("pipe://").is_err());
    assert!(Address::parse("pipe://name/more").is_err());

    let folder = std::path::Path::new("/run/user/7");
    let named = Address::parse("pipe://door").unwrap();
    if cfg!(unix) {
        let found = named.pipe_name(Some(folder)).unwrap();
        assert!(found.path().starts_with(folder), "{found:?}");
        assert!(matches!(named.pipe_name(None), Err(OpenError::Settings(_))));
    } else {
        assert!(named.pipe_name(None).is_ok());
    }
}

#[cfg(all(feature = "pipe", feature = "tcp"))]
#[test]
fn an_address_of_another_carrier_names_no_pipe() {
    let address = Address::parse("tcp://host:1").unwrap();
    assert_eq!(
        address.pipe_name(None).unwrap_err(),
        OpenError::NotTaken(Carrier::Tcp)
    );
}

#[cfg(feature = "websocket")]
#[test]
fn a_web_address_keeps_its_path_and_hides_its_query() {
    let text = "wss://host.example/link?token=hunter2";
    let address = Address::parse(text).unwrap();
    assert!(!address.to_string().contains("hunter2"), "{address}");
    assert!(!format!("{address:?} {:?}", address.place()).contains("hunter2"));
    assert!(format!("{:?}", address.place()).contains("host.example/link"));
    assert!(address.to_string().starts_with("wss://host.example/link"));
    assert_eq!(address.as_str_with_secrets(), text);
    assert_eq!(kind("ws://me:hunter2@host"), AddressError::Credentials);
}

#[cfg(feature = "webtransport")]
#[test]
fn webtransport_has_no_usual_port() {
    assert_eq!(kind("webtransport://host"), AddressError::NoPort);
    assert!(Address::parse("webtransport://host:4433/link").is_ok());
}

#[cfg(feature = "serial")]
#[test]
// Alone it is the only place there is.
#[allow(irrefutable_let_patterns)]
fn a_serial_address_takes_the_settings_of_a_line_and_no_others() {
    use coqui_transport_serial::Parity;
    let address = Address::parse("serial://COM3?baud=9600&parity=even").unwrap();
    let Place::Serial { device, options } = &address.place else {
        panic!("{address:?}");
    };
    assert_eq!(device, "COM3");
    assert_eq!(
        (options.baud, options.parity),
        (Some(9600), Some(Parity::Even))
    );
    assert_eq!(address.to_string(), "serial://COM3?baud=9600&parity=even");
    let Place::Serial { device, .. } = Address::parse("serial:///dev/ttyUSB0").unwrap().place
    else {
        panic!();
    };
    assert_eq!(device, "/dev/ttyUSB0");
    assert!(matches!(
        kind("serial://COM3?baud=0"),
        AddressError::Serial(SerialError::Value {
            setting: "baud",
            ..
        })
    ));
    assert!(Address::parse("serial://COM3?speed=9600").is_err());

    let mut own = SerialOptions::default();
    own.set("baud", "300").unwrap();
    let with = options.or(own);
    assert_eq!(with.baud, Some(9600));
    assert_eq!(SerialOptions::default().or(own).baud, Some(300));
}

#[cfg(feature = "stdio")]
#[test]
fn a_command_is_split_by_spaces_and_quotes_and_shows_only_its_program() {
    let address =
        Address::parse(r#"stdio://C:\bin\ssh.exe -i "my key" host '--say=a "b"'"#).unwrap();
    assert!(
        address.place
            == Place::Command(
                [r"C:\bin\ssh.exe", "-i", "my key", "host", r#"--say=a "b""#]
                    .map(str::to_owned)
                    .to_vec()
            )
    );
    let shown = address.to_string();
    assert!(
        shown.starts_with(r"stdio://C:\bin\ssh.exe") && !shown.contains("key"),
        "{shown}"
    );
    let shown = format!("{:?}", address.place());
    assert!(
        shown.contains("ssh.exe") && !shown.contains("key"),
        "{shown}"
    );
    assert_eq!(
        kind("stdio://a 'b"),
        AddressError::Command(CommandError::UnclosedQuote)
    );
    assert_eq!(kind("stdio://"), AddressError::Command(CommandError::Empty));
    assert!(Address::parse("stdio://ssh user:word@host #1").is_ok());
}
