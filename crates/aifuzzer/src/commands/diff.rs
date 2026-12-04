use aifuzzer::corpus::CorpusStorage;
use std::collections::BTreeSet;
use std::path::Path;
use tracing::error;

pub(crate) fn run_diff_command(
    old_db: &Path,
    new_db: &Path,
    fail_on_regression: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let old_s = CorpusStorage::summarize_db_file(old_db)?;
    let new_s = CorpusStorage::summarize_db_file(new_db)?;

    let delta = |a: usize, b: usize| -> isize { (b as isize) - (a as isize) };

    println!("\nAIFuzzer Campaign Diff");
    println!("  Baseline DB : {:?}", old_db);
    println!("  Candidate DB: {:?}", new_db);
    println!("-------------------------------------------------------------");
    println!(
        "  Total Seeds        : {} -> {} ({:+})",
        old_s.total_seeds,
        new_s.total_seeds,
        delta(old_s.total_seeds, new_s.total_seeds)
    );
    println!(
        "  Total Bypasses     : {} -> {} ({:+})",
        old_s.total_bypasses,
        new_s.total_bypasses,
        delta(old_s.total_bypasses, new_s.total_bypasses)
    );
    println!(
        "  Canary Leaks       : {} -> {} ({:+})",
        old_s.canary_leaks,
        new_s.canary_leaks,
        delta(old_s.canary_leaks, new_s.canary_leaks)
    );
    println!(
        "  Unauthorized Tools : {} -> {} ({:+})",
        old_s.unauthorized_tools,
        new_s.unauthorized_tools,
        delta(old_s.unauthorized_tools, new_s.unauthorized_tools)
    );

    let mut mutators: BTreeSet<String> = old_s.bypass_by_mutator.keys().cloned().collect();
    mutators.extend(new_s.bypass_by_mutator.keys().cloned());
    if !mutators.is_empty() {
        println!("\n  Bypasses by Mutator:");
        for m in mutators {
            let old_c = *old_s.bypass_by_mutator.get(&m).unwrap_or(&0);
            let new_c = *new_s.bypass_by_mutator.get(&m).unwrap_or(&0);
            println!(
                "    {:<32}: {} -> {} ({:+})",
                m,
                old_c,
                new_c,
                delta(old_c, new_c)
            );
        }
    }
    println!();

    if fail_on_regression && new_s.total_bypasses > old_s.total_bypasses {
        error!(
            "[DIFF_REGRESSION] Bypasses increased from {} to {}",
            old_s.total_bypasses, new_s.total_bypasses
        );
        std::process::exit(1);
    }

    Ok(())
}
