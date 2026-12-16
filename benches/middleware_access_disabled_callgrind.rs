use gungraun::{library_benchmark, library_benchmark_group, main};
use std::sync::LazyLock;
use treetop_rest::config::AdmissionConfig;

fn setup() -> &'static AdmissionConfig {
    static OPEN: LazyLock<AdmissionConfig> = LazyLock::new(AdmissionConfig::default);
    &OPEN
}

fn teardown(enabled: bool) {
    assert!(!enabled);
}

// Server startup borrows the config and keeps only the boolean. Gungraun
// consumes the result outside the measured function.
#[library_benchmark(setup = setup, teardown = teardown)]
fn access_disabled(config: &AdmissionConfig) -> bool {
    config.enabled()
}

library_benchmark_group!(name = middleware_access_disabled; benchmarks = access_disabled);

main!(library_benchmark_groups = middleware_access_disabled);
