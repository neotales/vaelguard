//! Entrypoint for the `vaelkeep-desktop` native Rune application.

#![forbid(unsafe_code)]

use rune::App;

fn main() {
    App::new(vaelkeep_desktop::app_spec())
        .exclude_from_capture(true)
        .run();
}
