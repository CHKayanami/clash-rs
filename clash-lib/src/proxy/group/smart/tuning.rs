use serde::Serialize;
use std::{cmp::Ordering, time::Duration};
use tracing::debug;

use crate::session::{Network, Session};

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrafficStats {
    /// Total bytes uploaded in this session
    pub bytes_uploaded: u64,
    /// Total bytes downloaded in this session
    pub bytes_downloaded: u64,
    /// Duration of the connection
    pub connection_duration: Duration,
    /// Average throughput in bytes per second
    pub average_throughput: f64,
    /// Peak throughput observed
    pub peak_throughput: f64,
    /// Frequency of requests per second
    pub request_frequency: f64,
    /// Whether traffic flows both ways significantly
    pub is_bidirectional: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum TrafficPatternType {
    /// Web browsing - moderate download, low upload, short-medium duration
    WebBrowsing,
    /// Video streaming - high download, low upload, long duration, steady
    /// throughput
    VideoStreaming,
    /// File download - very high download, minimal upload, variable duration
    FileDownload,
    /// File upload - minimal download, high upload, variable duration
    FileUpload,
    /// Gaming - low throughput, high frequency, bidirectional, low latency
    /// critical
    Gaming,
    /// Voice call - moderate bidirectional, steady throughput, medium duration
    VoiceCall,
    /// Video call - high bidirectional, steady throughput, medium-long duration
    VideoCall,
    /// Messaging - very low throughput, sporadic, bidirectional
    Messaging,
    /// Unknown pattern
    Unknown,
}

/// Result of traffic pattern analysis with confidence score
#[derive(Clone, Debug)]
pub struct TrafficPattern {
    pub pattern_type: TrafficPatternType,
    /// Confidence score from 0.0 to 1.0
    pub confidence: f64,
}

#[derive(Clone, Default)]
pub struct SiteTuning {
    pub delay_weight: Option<f64>,
    pub packet_loss_weight: Option<f64>,
    pub rtt_weight: Option<f64>,
    pub alive_penalty: Option<f64>,
}

/// Analyzes traffic characteristics using multiple detection algorithms and
/// applies confidence boosting based on session context.
pub fn analyze_traffic_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    if stats.bytes_uploaded + stats.bytes_downloaded < 1024 {
        return TrafficPattern {
            pattern_type: TrafficPatternType::Unknown,
            confidence: 0.1,
        };
    }

    let patterns = [
        detect_streaming_pattern(stats, sess),
        detect_download_pattern(stats, sess),
        detect_upload_pattern(stats, sess),
        detect_gaming_pattern(stats, sess),
        detect_voip_pattern(stats, sess),
        detect_video_call_pattern(stats, sess),
        detect_web_browsing_pattern(stats, sess),
        detect_messaging_pattern(stats, sess),
    ];

    let best_pattern = patterns
        .into_iter()
        .max_by(|a, b| {
            a.confidence
                .partial_cmp(&b.confidence)
                .unwrap_or(Ordering::Equal)
        })
        .unwrap_or(TrafficPattern {
            pattern_type: TrafficPatternType::Unknown,
            confidence: 0.0,
        });

    debug!(
        "Traffic pattern analysis for {}: {:?} (confidence: {:.2})",
        sess.destination.host(),
        best_pattern.pattern_type,
        best_pattern.confidence
    );

    best_pattern
}

/// Computes site tuning parameters based on session characteristics and
/// traffic statistics.
pub fn get_site_tuning(
    sess: &Session,
    traffic_stats: Option<&TrafficStats>,
) -> SiteTuning {
    if let Some(stats) = traffic_stats {
        let pattern = analyze_traffic_pattern(stats, sess);

        if pattern.confidence > 0.6 {
            let mut tuning = match pattern.pattern_type {
                TrafficPatternType::Gaming => SiteTuning {
                    delay_weight: Some(0.1),
                    packet_loss_weight: Some(8000.0),
                    rtt_weight: Some(0.1),
                    alive_penalty: Some(20000.0),
                },
                TrafficPatternType::VoiceCall => SiteTuning {
                    delay_weight: Some(0.2),
                    packet_loss_weight: Some(6000.0),
                    rtt_weight: Some(0.2),
                    alive_penalty: Some(15000.0),
                },
                TrafficPatternType::VideoCall => SiteTuning {
                    delay_weight: Some(0.4),
                    packet_loss_weight: Some(5000.0),
                    rtt_weight: Some(0.3),
                    alive_penalty: Some(12000.0),
                },
                TrafficPatternType::VideoStreaming => SiteTuning {
                    delay_weight: Some(0.5),
                    packet_loss_weight: Some(4000.0),
                    rtt_weight: Some(0.4),
                    alive_penalty: Some(10000.0),
                },
                TrafficPatternType::WebBrowsing => SiteTuning {
                    delay_weight: Some(0.6),
                    packet_loss_weight: Some(2000.0),
                    rtt_weight: Some(0.5),
                    alive_penalty: Some(6000.0),
                },
                TrafficPatternType::Messaging => SiteTuning {
                    delay_weight: Some(0.8),
                    packet_loss_weight: Some(1500.0),
                    rtt_weight: Some(0.4),
                    alive_penalty: Some(5000.0),
                },
                TrafficPatternType::FileUpload => SiteTuning {
                    delay_weight: Some(1.2),
                    packet_loss_weight: Some(800.0),
                    rtt_weight: Some(0.8),
                    alive_penalty: Some(4000.0),
                },
                TrafficPatternType::FileDownload => SiteTuning {
                    delay_weight: Some(1.5),
                    packet_loss_weight: Some(500.0),
                    rtt_weight: Some(1.0),
                    alive_penalty: Some(3000.0),
                },
                TrafficPatternType::Unknown => get_fallback_tuning(sess),
            };

            let data_size_factor = calculate_data_size_factor(stats);
            if let Some(ref mut delay_weight) = tuning.delay_weight {
                *delay_weight *= data_size_factor;
            }
            return tuning;
        }
    }

    get_fallback_tuning(sess)
}

fn detect_streaming_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
        stats.bytes_downloaded as f64
            / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
    } else {
        0.0
    };

    let duration_secs = stats.connection_duration.as_secs();
    let mut confidence = 0.0;

    let host = sess.destination.host().to_lowercase();
    if host.contains("youtube")
        || host.contains("netflix")
        || host.contains("twitch")
        || host.contains("video")
        || host.contains("stream")
        || host.contains("hls")
    {
        confidence += 0.2;
    }

    if download_ratio > 0.88 {
        confidence += 0.3;
    }

    match duration_secs {
        0..=60 => {}
        61..=300 => confidence += 0.1,
        301..=1800 => confidence += 0.25,
        _ => confidence += 0.3,
    }

    if stats.average_throughput > 500_000.0
        && stats.average_throughput < 100_000_000.0
    {
        confidence += 0.25;
    }

    if stats.peak_throughput > 0.0 && stats.average_throughput > 0.0 {
        let variance_ratio = stats.peak_throughput / stats.average_throughput;
        if variance_ratio < 4.0 {
            confidence += 0.15;
        }
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::VideoStreaming,
        confidence,
    }
}

fn detect_download_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
        stats.bytes_downloaded as f64
            / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
    } else {
        0.0
    };

    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();

    if host.contains("cdn")
        || host.contains("download")
        || host.contains("files")
        || host.contains("github")
        || host.contains("releases")
    {
        confidence += 0.2;
    }

    if download_ratio > 0.94 {
        confidence += 0.4;
    }

    if stats.average_throughput > 5_000_000.0 {
        confidence += 0.3;
    }

    match stats.bytes_downloaded {
        10_000_000..=100_000_000 => confidence += 0.2,
        100_000_001.. => confidence += 0.3,
        _ => {}
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::FileDownload,
        confidence,
    }
}

fn detect_upload_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let upload_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
        stats.bytes_uploaded as f64
            / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
    } else {
        0.0
    };

    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();

    if host.contains("upload")
        || host.contains("cloud")
        || host.contains("drive")
        || host.contains("storage")
        || host.contains("backup")
    {
        confidence += 0.2;
    }

    if upload_ratio > 0.75 {
        confidence += 0.4;
    }

    if stats.average_throughput > 2_000_000.0 {
        confidence += 0.3;
    }

    if stats.bytes_uploaded > 20_000_000 {
        confidence += 0.3;
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::FileUpload,
        confidence,
    }
}

fn detect_gaming_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();
    let port = sess.destination.port();

    if host.contains("game")
        || host.contains("steam")
        || host.contains("riot")
        || host.contains("blizzard")
        || host.contains("xbox")
        || host.contains("playstation")
    {
        confidence += 0.3;
    }

    if matches!(port, 3478..=3480 | 27000..=28000 | 7777..=7784) {
        confidence += 0.2;
    }

    if stats.request_frequency > 20.0 {
        confidence += 0.3;
    }

    if stats.average_throughput < 1_000_000.0 && stats.is_bidirectional {
        confidence += 0.3;
    }

    if stats.connection_duration.as_secs() > 600 {
        confidence += 0.2;
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::Gaming,
        confidence,
    }
}

fn detect_voip_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let upload_download_ratio = if stats.bytes_downloaded > 0 {
        stats.bytes_uploaded as f64 / stats.bytes_downloaded as f64
    } else {
        f64::INFINITY
    };

    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();

    if host.contains("skype")
        || host.contains("zoom")
        || host.contains("teams")
        || host.contains("discord")
        || host.contains("webex")
        || host.contains("voip")
    {
        confidence += 0.3;
    }

    if upload_download_ratio > 0.4 && upload_download_ratio < 2.5 {
        confidence += 0.4;
    }

    if stats.average_throughput > 16_000.0
        && stats.average_throughput < 320_000.0
    {
        confidence += 0.3;
    }

    match stats.connection_duration.as_secs() {
        60..=3600 => confidence += 0.3,
        3601.. => confidence += 0.2,
        _ => {}
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::VoiceCall,
        confidence,
    }
}

fn detect_video_call_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let upload_download_ratio = if stats.bytes_downloaded > 0 {
        stats.bytes_uploaded as f64 / stats.bytes_downloaded as f64
    } else {
        f64::INFINITY
    };

    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();

    if host.contains("zoom")
        || host.contains("teams")
        || host.contains("meet")
        || host.contains("webex")
        || host.contains("facetime")
        || host.contains("hangouts")
    {
        confidence += 0.3;
    }

    if upload_download_ratio > 0.2 && upload_download_ratio < 5.0 {
        confidence += 0.3;
    }

    if stats.average_throughput > 200_000.0
        && stats.average_throughput < 15_000_000.0
    {
        confidence += 0.4;
    }

    if stats.connection_duration.as_secs() > 120 {
        confidence += 0.3;
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::VideoCall,
        confidence,
    }
}

fn detect_web_browsing_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let mut confidence = 0.0;
    let port = sess.destination.port();
    let host = sess.destination.host().to_lowercase();

    if port == 80 || port == 443 {
        confidence += 0.4;
    }

    if host.contains("www")
        || host.contains("com")
        || host.contains("org")
        || host.contains("net")
        || host.ends_with(".io")
    {
        confidence += 0.1;
    }

    let download_ratio = if stats.bytes_uploaded + stats.bytes_downloaded > 0 {
        stats.bytes_downloaded as f64
            / (stats.bytes_uploaded + stats.bytes_downloaded) as f64
    } else {
        0.0
    };

    if download_ratio > 0.65 && download_ratio < 0.93 {
        confidence += 0.3;
    }

    if stats.average_throughput > 50_000.0
        && stats.average_throughput < 8_000_000.0
    {
        confidence += 0.2;
    }

    if stats.connection_duration.as_secs() < 1800 {
        confidence += 0.1;
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::WebBrowsing,
        confidence,
    }
}

fn detect_messaging_pattern(
    stats: &TrafficStats,
    sess: &Session,
) -> TrafficPattern {
    let mut confidence = 0.0;
    let host = sess.destination.host().to_lowercase();

    if host.contains("whatsapp")
        || host.contains("telegram")
        || host.contains("signal")
        || host.contains("messenger")
        || host.contains("slack")
        || host.contains("discord")
    {
        confidence += 0.3;
    }

    if stats.average_throughput < 100_000.0 {
        confidence += 0.4;
    }

    if stats.is_bidirectional
        && stats.bytes_uploaded + stats.bytes_downloaded < 5_000_000
    {
        confidence += 0.3;
    }

    if stats.connection_duration.as_secs() > 300 {
        confidence += 0.3;
    }

    TrafficPattern {
        pattern_type: TrafficPatternType::Messaging,
        confidence,
    }
}

fn calculate_data_size_factor(stats: &TrafficStats) -> f64 {
    let total_bytes = stats.bytes_uploaded + stats.bytes_downloaded;

    match total_bytes {
        0..=1_000_000 => 1.0,
        1_000_001..=100_000_000 => 1.2,
        100_000_001..=1_000_000_000 => 1.5,
        _ => 2.0,
    }
}

fn get_fallback_tuning(sess: &Session) -> SiteTuning {
    let is_udp = matches!(sess.network, Network::Udp);
    let port = sess.destination.port();

    if is_udp {
        SiteTuning {
            delay_weight: Some(0.3),
            packet_loss_weight: Some(3000.0),
            rtt_weight: Some(0.3),
            alive_penalty: Some(15000.0),
        }
    } else if port == 80 || port == 443 {
        SiteTuning {
            delay_weight: Some(0.7),
            packet_loss_weight: Some(2000.0),
            rtt_weight: Some(0.7),
            alive_penalty: Some(8000.0),
        }
    } else if matches!(port, 21 | 22 | 115 | 989 | 990) {
        SiteTuning {
            delay_weight: Some(1.2),
            packet_loss_weight: Some(1000.0),
            rtt_weight: Some(1.2),
            alive_penalty: Some(5000.0),
        }
    } else {
        SiteTuning::default()
    }
}
