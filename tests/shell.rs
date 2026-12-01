use flowmon::shell;
use std::process::Command;

/// What a POSIX shell turns `line` into, one argument per entry.
fn sh_args(line: &str) -> Vec<String> {
    let out = Command::new("sh")
        .args([
            "-c",
            &format!("for a in {line}; do printf '%s\\0' \"$a\"; done"),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .split_terminator('\0')
        .map(String::from)
        .collect()
}

#[test]
fn plain_words_stay_readable() {
    assert_eq!(shell::quote("tcpdump"), "tcpdump");
    assert_eq!(shell::quote("-i"), "-i");
    assert_eq!(shell::quote("/usr/sbin/tcpdump"), "/usr/sbin/tcpdump");
}

#[test]
fn awkward_arguments_survive_a_shell_unchanged() {
    let args = [
        "udp port 5000",
        "",
        "it's",
        "a\"b",
        "$HOME `id` $(id) *",
        "back\\slash",
        "tab\there; rm -rf /tmp/x &",
        "new\nline",
        "ünïcödé",
    ];
    let line = shell::join(args.iter().copied());

    assert_eq!(sh_args(&line), args);
}

#[test]
fn quoting_twice_survives_two_shells() {
    let args = ["sh", "-c", "echo 'inner quote' \"and $dollar\""];
    let once = shell::join(args.iter().copied());
    let twice = shell::quote(&once);

    let after_first_shell = sh_args(&twice);
    assert_eq!(after_first_shell, std::slice::from_ref(&once));
    assert_eq!(sh_args(&after_first_shell[0]), args);
}
