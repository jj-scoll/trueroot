//! What the daemon does when a helper process gets no further.

use std::cell::Cell;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use trueroot::helper::{Helper, NoAnswer, Task, Wait, set_exe, stuck};

#[test]
fn an_answer_that_does_not_come_is_not_waited_for() {
    set_exe(Path::new(env!("CARGO_BIN_EXE_trueroot")));
    let mut helper = Helper::new(Task::Args);
    let wait = Wait::only(Duration::from_secs(20));
    let mut args = |text: &[u8]| {
        let (read, mut write) = std::io::pipe().unwrap();
        write.write_all(text).unwrap();
        drop(write);
        helper.ask(7, b"args", &[read.as_fd()], wait).unwrap();
        helper.answer(7, wait).unwrap().0
    };
    assert_eq!(args(b"node\0cli.js\0"), b"\0node\0cli.js\0");
    assert_eq!(args(b""), b"\0");
    // It would end the helper.
    let r = helper.ask(7, b"", &[], wait);
    assert!(matches!(r, Err(NoAnswer::Failed(_))), "{r:?}");
    let pid = helper.pid();
    assert!(pid.is_some());

    // Nothing is ever written: the read does not return.
    let (read, _write) = std::io::pipe().unwrap();
    let beats = Cell::new(0);
    let short = Wait {
        limit: Duration::from_secs(2),
        meanwhile: &|| beats.set(beats.get() + 1),
    };
    helper.ask(7, b"args", &[read.as_fd()], short).unwrap();
    let began = Instant::now();
    let r = helper.answer(7, short);
    assert!(matches!(r, Err(NoAnswer::Late)), "{r:?}");
    let took = began.elapsed();
    assert!(
        took >= short.limit && took < Duration::from_secs(10),
        "{took:?}"
    );
    assert!(beats.get() >= 4, "{} beats", beats.get());
    // This one ends when it is killed.
    assert_eq!((stuck(), helper.pid()), (0, None));

    // The next one is asked again.
    let (read, write) = std::io::pipe().unwrap();
    drop(write);
    helper.ask(7, b"args", &[read.as_fd()], wait).unwrap();
    assert_eq!(helper.answer(7, wait).unwrap().0, b"\0");
    assert_ne!(helper.pid(), pid);

    // A request it does not understand ends it.
    helper.ask(7, b"args", &[], wait).unwrap();
    assert_ne!(helper.answer(7, wait).unwrap().0[0], 0);
}
