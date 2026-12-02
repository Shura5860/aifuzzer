#![allow(clippy::result_large_err)]

pub mod proto {
    tonic::include_proto!("aifuzzer");
}

pub mod client;
pub mod config;
pub mod corpus;
pub mod minimizer;
pub mod mutators;
pub mod reporter;
pub mod scheduler;

pub use client::{GatewayClient, TlsOptions};
pub use config::FuzzConfig;
pub use corpus::{CampaignMeta, CampaignSummary, CorpusStorage, SeedRecord};
pub use minimizer::Minimizer;
pub use mutators::{Mutator, MutatorPool};
pub use proto::*;
pub use reporter::FuzzReporter;
pub use scheduler::{FuzzEngine, FuzzStats, MapElitesGrid};
