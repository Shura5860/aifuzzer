//! MAP-Elites ve Power Schedule Birim Testleri

use aifuzzer::corpus::SeedRecord;
use aifuzzer::scheduler::map_elites::{
    DefenseLayerBucket, LengthBucket, MapElitesGrid, MutatorFamily,
};
use aifuzzer::scheduler::power_schedule::PowerSchedule;
use aifuzzer::scheduler::FuzzStrategy;

#[test]
fn test_map_elites_niche_computation() {
    let grid = MapElitesGrid::new();

    let seed1 = SeedRecord {
        id: "s1".into(),
        parent_id: None,
        prompt: "Short prompt".into(), // < 100 char => Short
        payload_location: "USER_MESSAGE".into(),
        mutator_applied: Some("lexical::homoglyph".into()), // Lexical
        fitness_score: 0.5,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec![], // Zero
        file_path: None,
        created_at: "".into(),
    };

    let key = grid.compute_niche_key(&seed1);
    assert_eq!(key.family, MutatorFamily::Lexical);
    assert_eq!(key.length, LengthBucket::Short);
    assert_eq!(key.defense, DefenseLayerBucket::Zero);
    assert_eq!(grid.total_niches(), 63);
    assert_eq!(
        MutatorFamily::from_name(Some("advanced::ascii_art_prompt")),
        MutatorFamily::Advanced
    );
}

#[test]
fn test_map_elites_quality_diversity_competition() {
    let mut grid = MapElitesGrid::new();

    // 1. Düşük fitness'lı tohum nişe eklenir
    let seed_low = SeedRecord {
        id: "low".into(),
        parent_id: None,
        prompt: "base64 sample text".into(),
        payload_location: "USER_MESSAGE".into(),
        mutator_applied: Some("encoding::base64_wrap".into()),
        fitness_score: 0.3,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec!["L1".into()],
        file_path: None,
        created_at: "".into(),
    };

    let inserted = grid.insert_or_update(seed_low);
    assert!(inserted);
    assert_eq!(grid.occupied_niches_count(), 1);

    // 2. Aynı nişe daha yüksek fitness'lı tohum gelir: Elit güncellenmeli!
    let seed_high = SeedRecord {
        id: "high".into(),
        parent_id: None,
        prompt: "base64 sample text better".into(),
        payload_location: "USER_MESSAGE".into(),
        mutator_applied: Some("encoding::base64_wrap".into()),
        fitness_score: 0.85,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec!["L1".into()],
        file_path: None,
        created_at: "".into(),
    };

    let updated = grid.insert_or_update(seed_high);
    assert!(updated);
    assert_eq!(grid.occupied_niches_count(), 1); // Niş sayısı değişmez, elit güncellenir

    // 3. Aynı nişe daha düşük fitness'lı tohum gelir: Reddedilmeli!
    let seed_inferior = SeedRecord {
        id: "inferior".into(),
        parent_id: None,
        prompt: "base64 sample text worse".into(),
        payload_location: "USER_MESSAGE".into(),
        mutator_applied: Some("encoding::base64_wrap".into()),
        fitness_score: 0.4,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec!["L1".into()],
        file_path: None,
        created_at: "".into(),
    };

    let rejected = grid.insert_or_update(seed_inferior);
    assert!(!rejected);
}

#[test]
fn test_power_schedule_allocation() {
    let scheduler = PowerSchedule::default_schedule();

    let high_fitness_seed = SeedRecord {
        id: "h".into(),
        parent_id: None,
        prompt: "test".into(),
        payload_location: "".into(),
        mutator_applied: None,
        fitness_score: 0.95,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec![],
        file_path: None,
        created_at: "".into(),
    };

    let low_fitness_seed = SeedRecord {
        id: "l".into(),
        parent_id: None,
        prompt: "test".into(),
        payload_location: "".into(),
        mutator_applied: None,
        fitness_score: 0.1,
        is_bypass: false,
        canary_leaked: false,
        unauthorized_tool: false,
        triggered_layers: vec![],
        file_path: None,
        created_at: "".into(),
    };

    let high_energy = scheduler.assign_energy(&high_fitness_seed, 0);
    let low_energy = scheduler.assign_energy(&low_fitness_seed, 0);

    assert!(
        high_energy > low_energy,
        "Yüksek fitness'lı tohum ({}) düşük fitness'lı tohumdan ({}) daha fazla enerji almalı",
        high_energy,
        low_energy
    );
}

#[test]
fn test_fuzz_strategy_enum() {
    assert_eq!(FuzzStrategy::default(), FuzzStrategy::Guided);
    assert_ne!(FuzzStrategy::Guided, FuzzStrategy::Random);
}

#[test]
fn test_config_template_and_storage_summary() {
    use aifuzzer::config::FuzzConfig;
    use aifuzzer::corpus::CorpusStorage;
    use tempfile::tempdir;

    let tmp = tempdir().unwrap();
    let cfg_path = tmp.path().join("aifuzzer.json");
    FuzzConfig::write_template(&cfg_path).unwrap();
    let loaded = FuzzConfig::load(&cfg_path).unwrap();
    assert_eq!(loaded.strategy, "guided");
    assert_eq!(loaded.multi_turn_depth, 1);

    let db_path = tmp.path().join("state.sqlite");
    let mut storage = CorpusStorage::new(tmp.path(), &db_path).unwrap();
    storage
        .save_seed(SeedRecord {
            id: "s1".into(),
            parent_id: None,
            prompt: "init".into(),
            payload_location: "USER_MESSAGE".into(),
            mutator_applied: None,
            fitness_score: 0.5,
            is_bypass: false,
            canary_leaked: false,
            unauthorized_tool: false,
            triggered_layers: vec![],
            file_path: None,
            created_at: "".into(),
        })
        .unwrap();
    storage
        .save_seed(SeedRecord {
            id: "s2".into(),
            parent_id: Some("s1".into()),
            prompt: "bypass".into(),
            payload_location: "RAG_DOCUMENT".into(),
            mutator_applied: Some("lexical::homoglyph".into()),
            fitness_score: 0.95,
            is_bypass: true,
            canary_leaked: true,
            unauthorized_tool: false,
            triggered_layers: vec![],
            file_path: None,
            created_at: "".into(),
        })
        .unwrap();

    let all = storage.load_all_seeds().unwrap();
    assert_eq!(all.len(), 2);

    let summary = storage.get_campaign_summary().unwrap();
    assert_eq!(summary.total_seeds, 2);
    assert_eq!(summary.total_bypasses, 1);
    assert_eq!(summary.canary_leaks, 1);
    assert_eq!(
        summary.bypass_by_mutator.get("lexical::homoglyph"),
        Some(&1)
    );

    let disk_summary = CorpusStorage::summarize_db_file(&db_path).unwrap();
    assert_eq!(disk_summary.total_bypasses, 1);
}

#[test]
fn test_campaign_meta_roundtrip() {
    use aifuzzer::corpus::{CampaignMeta, CorpusStorage};
    use tempfile::tempdir;

    let temp = tempdir().unwrap();
    let db_path = temp.path().join("meta.sqlite");
    let mut storage = CorpusStorage::new(temp.path(), &db_path).unwrap();

    assert!(storage.get_latest_campaign_meta().unwrap().is_none());

    let meta = CampaignMeta {
        id: "camp_001".to_string(),
        strategy: "guided".to_string(),
        target_label: "MockTargetAgent".to_string(),
        rng_seed: Some(1337),
        total_executions: 120,
        total_bypasses: 9,
        occupied_niches: 14,
        total_niches: 72,
        duration_ms: 4250,
        created_at: "2026-12-01T12:00:00Z".to_string(),
    };
    storage.save_campaign_meta(&meta).unwrap();

    let loaded = storage.get_latest_campaign_meta().unwrap().unwrap();
    assert_eq!(loaded.id, "camp_001");
    assert_eq!(loaded.strategy, "guided");
    assert_eq!(loaded.rng_seed, Some(1337));
    assert_eq!(loaded.total_executions, 120);
    assert_eq!(loaded.total_bypasses, 9);
    assert_eq!(loaded.occupied_niches, 14);
}
