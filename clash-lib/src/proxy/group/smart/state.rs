//! State management for smart proxy group
//!
//! This module provides centralized state management for the smart proxy
//! group, coordinating between different components like penalties,
//! statistics, and preferences.

use std::collections::HashMap;

use crate::{
    common::utils::current_timestamp_secs,
    session::Session,
};
use super::tuning::TrafficStats;
use serde::{Deserialize, Serialize};

use super::{
    penalty::ProxyPenalty,
    stats::{SiteStats, TrafficStatsCollector},
};

/// Serializable data for smart state persistence
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmartStateData {
    /// Penalty tracking per proxy
    pub penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>,
}

/// Centralized state manager for smart proxy group
///
/// Coordinates all stateful components of the smart proxy group including
/// penalties, site statistics, traffic monitoring, and preferences.
pub struct SmartState {
    pub(super) dirty: bool,
    /// Penalty tracking per proxy
    penalty: HashMap<String, ProxyPenalty>,
    /// Site-specific statistics per proxy
    pub site_stats: HashMap<String, HashMap<String, SiteStats>>, /* Proxy name -> Site -> Stats */
    /// Real-time traffic statistics collector
    traffic_collector: TrafficStatsCollector,
}

impl SmartState {
    /// Create a new SmartState with default configuration
    ///
    /// # Returns
    /// New SmartState instance with default settings
    pub fn new() -> Self {
        Self {
            dirty: false,
            penalty: HashMap::new(),
            site_stats: HashMap::new(),
            traffic_collector: TrafficStatsCollector::new(),
        }
    }

    /// Create a new SmartState from imported data
    ///
    /// # Arguments
    /// * `data` - Optional `SmartStateData` to import
    ///
    /// # Returns
    /// New SmartState instance initialized from data or defaults
    pub fn new_with_imported_data(data: Option<SmartStateData>) -> Self {
        if let Some(mut imported_data) = data {
            for sites in imported_data.site_stats.values_mut() {
                for stats in sites.values_mut() {
                    stats.rebuild_summary();
                }
            }
            Self {
                dirty: false,
                penalty: imported_data.penalty,
                site_stats: imported_data.site_stats,
                traffic_collector: TrafficStatsCollector::new(),
            }
        } else {
            Self::new() // Use default constructor
        }
    }

    pub fn penalty_score(&mut self, proxy_name: &str, now: u64) -> f64 {
        self.penalty.get_mut(proxy_name).map_or(0.0, |penalty| {
            penalty.decay_at(now);
            penalty.value()
        })
    }

    fn get_site_stats_mut(
        &mut self,
        proxy_name: &str,
        site: &str,
        now: u64,
    ) -> &mut SiteStats {
        self.site_stats
            .entry(proxy_name.to_string())
            .or_default()
            .entry(site.to_string())
            .or_insert_with(|| SiteStats::new(now))
    }

    /// Get site statistics for a proxy-site combination (read-only)
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy
    /// * `site` - Site identifier (hostname or IP)
    ///
    /// # Returns
    /// Reference to site statistics, or None if not found
    pub fn get_site_stats(
        &self,
        proxy_name: &str,
        site: &str,
        now: u64,
    ) -> Option<&SiteStats> {
        self.site_stats
            .get(proxy_name)
            .and_then(|sites| sites.get(site))
            .filter(|stats| !stats.is_stale_at(now))
    }

    /// Record a connection result for penalty and statistics tracking
    ///
    /// # Arguments
    /// * `proxy_name` - Name of the proxy used
    /// * `site` - Site that was accessed
    /// * `dest_ip` - Optional destination IP address
    /// * `delay` - Connection delay in milliseconds
    /// * `success` - Whether the connection was successful
    pub fn record_connection_result(
        &mut self,
        proxy_name: &str,
        site: &str,
        dest_ip: Option<&str>,
        delay: f64,
        success: bool,
    ) {
        let now = current_timestamp_secs();
        self.dirty = true;
        let penalty = self.penalty.entry(proxy_name.to_owned())
            .or_insert_with(|| ProxyPenalty::new(now));
        if success {
            penalty.reward(now);
        } else {
            penalty.add_penalty(now);
        }

        // Update site statistics
        let site_stats = self.get_site_stats_mut(proxy_name, site, now);
        site_stats.add_result(delay, success, now);

        // Update IP statistics if available
        if let Some(ip) = dest_ip {
            let ip_stats = self.get_site_stats_mut(proxy_name, ip, now);
            ip_stats.add_result(delay, success, now);
        }
    }

    /// Generate session ID from session information
    ///
    /// # Arguments
    /// * `sess` - Session information
    ///
    /// # Returns
    /// Unique session identifier string
    pub fn generate_session_id(sess: &Session) -> String {
        format!("{}:{}->{}", sess.network, sess.source, sess.destination)
    }

    /// Start tracking traffic for a session
    ///
    /// # Arguments
    /// * `sess` - Session to start tracking
    pub fn start_traffic_tracking(&mut self, sess: &Session) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.start_session(&session_id);
    }

    /// Record traffic data for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    /// * `uploaded` - Bytes uploaded
    /// * `downloaded` - Bytes downloaded
    pub fn record_traffic(
        &mut self,
        sess: &Session,
        uploaded: u64,
        downloaded: u64,
    ) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector
            .record_transfer(&session_id, uploaded, downloaded);
    }

    /// Record a request event for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    pub fn record_request(&mut self, sess: &Session) {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.record_request(&session_id);
    }

    /// Get traffic statistics for a session
    ///
    /// # Arguments
    /// * `sess` - Session information
    ///
    /// # Returns
    /// Traffic statistics if available
    pub fn get_traffic_stats(&self, sess: &Session) -> Option<TrafficStats> {
        let session_id = Self::generate_session_id(sess);
        self.traffic_collector.get_stats(&session_id)
    }

    /// Clean up stale data to prevent memory leaks
    ///
    /// Removes outdated statistics, preferences, and other data
    /// that is no longer relevant or useful.
    pub fn cleanup_stale(&mut self) {
        let now = current_timestamp_secs();
        // Clean up stale site statistics and remove empty proxy entries
        self.site_stats.retain(|_proxy, sites| {
            let before = sites.len();
            sites.retain(|_, site_stat| !site_stat.is_stale_at(now));
            self.dirty |= sites.len() != before;
            !sites.is_empty() // Remove proxy entry if no sites left
        });

        // Clean up old traffic data
        self.traffic_collector.cleanup_old_sessions();

        // Clean up penalties: decay and remove negligible ones
        self.penalty.retain(|_, penalty| {
            penalty.decay_at(now);
            self.dirty |= penalty.value() == 0.0;
            penalty.value() > 0.0
        });
    }

    /// Export state data for persistence
    pub fn export_data(&self) -> SmartStateData {
        SmartStateData {
            penalty: self.penalty.clone(),
            site_stats: self.site_stats.clone(),
        }
    }
}

impl Default for SmartState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smart_state_creation() {
        let state = SmartState::new();
        assert!(state.penalty.is_empty());
        assert!(state.site_stats.is_empty());
    }

    #[test]
    fn expired_site_history_is_hidden_between_background_sweeps() {
        let mut state = SmartState::new();
        let now = current_timestamp_secs();
        state.record_connection_result("proxy", "example.com", None, 20.0, true);

        assert!(state.get_site_stats("proxy", "example.com", now).is_some());
        assert!(state.get_site_stats("proxy", "example.com", now + 302).is_none());
        assert!(state.site_stats["proxy"].contains_key("example.com"));
    }

    #[test]
    fn imported_history_rebuilds_runtime_summary() {
        let data = r#"{"penalty":{},"site_stats":{"proxy":{"example.com":{
            "delay_history":[120.0,110.0,100.0],
            "success_history":[true,true,true,false],
            "last_attempt_secs":100
        }}}}"#;
        let state = SmartState::new_with_imported_data(Some(
            serde_json::from_str(data).unwrap(),
        ));
        let summary = state.get_site_stats("proxy", "example.com", 100)
            .unwrap().summary();
        assert_eq!(summary.success_rate, 0.75);
        assert_eq!(summary.trend, 1);
        assert!(summary.delay_score > 100.0);
        assert!(summary.stability > 0.0);
        let exported = serde_json::to_value(state.export_data()).unwrap();
        assert_eq!(exported, serde_json::from_str::<serde_json::Value>(data).unwrap());
    }

    #[test]
    fn test_penalty_tracking() {
        let mut state = SmartState::new();

        // Record a failure
        state.record_connection_result("proxy1", "example.com", None, 1000.0, false);

        assert!(state.penalty_score("proxy1", current_timestamp_secs()) > 0.0);
    }
}
