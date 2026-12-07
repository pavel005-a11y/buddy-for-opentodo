use std::{error::Error, time::Duration};

use opentodo_core::ServerOrigin;
use reqwest::{redirect::Policy, Certificate, Client};

fn show_error(error: reqwest::Error) {
    let error = error.without_url();
    let mut cause: Option<&dyn Error> = Some(&error);
    for depth in 0..12 {
        let Some(current) = cause else {
            break;
        };
        let detail = current.to_string();
        // Do not expose URLs, which may contain proxy credentials.
        if detail.contains("://") {
            println!("  [{depth}] (URL-containing detail omitted)");
        } else {
            println!("  [{depth}] {detail}");
        }
        cause = current.source();
    }
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let Some(input) = args.next() else {
        eprintln!("Usage: tls_probe.exe HTTPS_ORIGIN [ROOT_CA_PEM]");
        return;
    };
    let origin = match ServerOrigin::parse(&input) {
        Ok(origin) => origin,
        Err(message) => {
            eprintln!("Invalid HTTPS origin: {message}");
            return;
        }
    };
    let root = match args.next() {
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => match Certificate::from_pem(&bytes) {
                Ok(root) => Some(root),
                Err(_) => {
                    eprintln!("Could not parse the supplied PEM certificate.");
                    return;
                }
            },
            Err(_) => {
                eprintln!("Could not read the supplied PEM certificate.");
                return;
            }
        },
        None => None,
    };
    if args.next().is_some() {
        eprintln!("Unexpected argument.");
        return;
    }

    let url = format!("{}/api/v1/me", origin.as_str());
    println!("Buddy Windows TLS lab probe R2 (no API token; no task data)");
    println!("Any HTTP status proves that the HTTPS transport completed.");
    let cases = [
        ("default", false, false, false),
        ("direct", true, false, false),
        ("direct HTTP/1.1", true, true, false),
        ("explicit CA", false, false, true),
        ("direct with explicit CA", true, false, true),
        ("direct HTTP/1.1 with explicit CA", true, true, true),
    ];

    for (name, direct, http1, explicit_ca) in cases {
        if explicit_ca && root.is_none() {
            continue;
        }
        println!("\n{name}:");
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10));
        if direct {
            builder = builder.no_proxy();
        }
        if http1 {
            builder = builder.http1_only();
        }
        if explicit_ca {
            if let Some(certificate) = root.as_ref() {
                builder = builder.add_root_certificate(certificate.clone());
            }
        }
        match builder.build() {
            Ok(client) => match client.get(&url).send().await {
                Ok(response) => println!("  HTTP {}", response.status().as_u16()),
                Err(error) => show_error(error),
            },
            Err(error) => show_error(error),
        }
    }
}
