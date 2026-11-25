//! Entrypoint for the `vaelsguard-desktop` native Rune application.

#![forbid(unsafe_code)]

use rune::App;

fn main() {
    App::new(vaelsguard_desktop::app_spec())
        .exclude_from_capture(true)
        .run();
}
