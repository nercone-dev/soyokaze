//! The `soyocurl` command.

fn main() -> std::process::ExitCode {
    let words: Result<Vec<String>, std::ffi::OsString> = std::env::args_os().skip(1).map(std::ffi::OsString::into_string).collect();
    match words {
        Ok(words) => std::process::ExitCode::from(soyocurl::runner::Runner::main(words)),
        // Options are held as text. Replacing what is not would send other
        // data, or name another file, than the one asked for.
        Err(word) => {
            soyocurl::report::Report::error(&format!("the argument {:?} is not UTF-8, which this build needs; give the data in a file (@file)", word));
            std::process::ExitCode::from(2)
        }
    }
}
