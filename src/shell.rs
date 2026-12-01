//! POSIX shell quoting, for commands that cross a shell (the remote side of ssh).
//!
//! Commands are always built as argument lists; they become a string only at a shell
//! boundary, through [`join`]. Each crossing quotes once more.

/// Quote one argument so a POSIX shell reads it back unchanged. Plain words stay bare
/// for readable `flowmon plan` output; anything else is single-quoted.
pub fn quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,@+%".contains(c));
    if plain {
        return arg.to_string();
    }
    // Inside single quotes nothing is special except the quote itself: end the quoted
    // run, add an escaped quote, start a new run.
    format!("'{}'", arg.replace('\'', r"'\''"))
}

/// Quote each argument and join them into one shell command line.
pub fn join<'a>(args: impl IntoIterator<Item = &'a str>) -> String {
    args.into_iter().map(quote).collect::<Vec<_>>().join(" ")
}
