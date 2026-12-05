//! Entrypoint for the `vaelguard-desktop` native Rune application.

#![forbid(unsafe_code)]

use rune::App;

fn main() {
    App::new(vaelguard_desktop::app_spec())
        .exclude_from_capture(true)
        .run();
}
