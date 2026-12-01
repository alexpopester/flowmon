use flowmon::gauge::Pattern;

fn first(line: &str) -> Option<f64> {
    Pattern::default().extract(line)
}

fn with(pattern: &str, line: &str) -> Option<f64> {
    pattern.parse::<Pattern>().unwrap().extract(line)
}

#[test]
fn without_a_pattern_the_first_number_on_the_line_is_the_value() {
    assert_eq!(first("load average: 0.42, 0.30, 0.25"), Some(0.42));
    assert_eq!(first("queue=17 msgs"), Some(17.0));
    assert_eq!(first("drift -3.5 ms"), Some(-3.5));
    assert_eq!(first("1.5e3"), Some(1500.0));
    assert_eq!(first("no numbers here"), None);
}

#[test]
fn a_dash_inside_a_word_is_not_a_minus_sign() {
    assert_eq!(first("eth-1 up"), Some(1.0));
}

#[test]
fn a_pattern_says_which_number_by_the_text_around_it() {
    assert_eq!(
        with("lag: {}", "group a partitions: 3 lag: 1234 msgs"),
        Some(1234.0)
    );
    assert_eq!(
        with("{} connections", "estab 3, 42 connections"),
        Some(42.0)
    );
    assert_eq!(with("p99={}ms", "p50=3ms p99=17.5ms"), Some(17.5));
}

#[test]
fn a_line_without_the_pattern_has_no_value() {
    assert_eq!(with("lag: {}", "partitions: 3"), None);
    assert_eq!(with("lag: {}", "lag: unknown"), None);
    assert_eq!(with("{} connections", "42 sockets"), None);
}

#[test]
fn a_pattern_needs_exactly_one_placeholder() {
    assert!("lag".parse::<Pattern>().is_err());
    assert!("{} of {}".parse::<Pattern>().is_err());
}
