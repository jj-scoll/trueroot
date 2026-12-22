//! What the daemon adds to every event before it is written.

use trueroot_events::{Agent, Event, Host, HostOs};

/// `e` as the daemon writes it: with the host, the agent and, on a coverage
/// event, the kernel and the architecture.
pub fn stamped(mut e: Event) -> Event {
    let coverage = e.event.action == "coverage";
    e.host = Some(Host {
        name: "host-a".into(),
        id: "00112233445546778899aabbccddeeff".into(),
        architecture: coverage.then(|| "x86_64".into()),
        os: coverage.then(|| HostOs {
            kernel: "6.12.0-1-generic".into(),
        }),
    });
    e.agent = Some(Agent {
        r#type: "trueroot".into(),
        version: "0.0.0".into(),
    });
    e
}
