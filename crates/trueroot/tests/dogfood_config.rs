//! The dogfood box's config (`deploy/dogfood/config.toml`) parses and every
//! key it sets differs from the default. `Config::parse` ignores unknown
//! keys, so a misspelled key would otherwise silently keep the default.

use trueroot::config::{AvMode, Config};
use trueroot_events::FimMode;

const DOGFOOD: &str = include_str!("../../../deploy/dogfood/config.toml");

#[test]
fn dogfood_config_sets_every_key_it_names() {
    let c = Config::parse(DOGFOOD).expect("dogfood config parses");
    let d = Config::default();
    assert_eq!(c.ecs_retention_days, 14);
    assert_ne!(c.ecs_retention_days, d.ecs_retention_days);
    assert!(c.fim_enabled && !d.fim_enabled);
    assert!(c.av_enabled && !d.av_enabled);
    assert_eq!(c.fim_mode, FimMode::Audit);
    assert_eq!(c.av_mode, AvMode::Audit);
    assert!(c.net_enabled);
    assert!(!c.enforce_enabled);
    assert!(!c.response_enabled);
}
