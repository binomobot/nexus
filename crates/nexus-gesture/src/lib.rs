//! NEXUS gesture recognition: hand landmarks, five-gesture classification,
//! temporal stabilization, and ONNX Runtime integration interface.
//!
//! This crate defines the gesture types, landmark data structures, and the
//! recognition pipeline. ONNX Runtime model inference is intentionally
//! left as an integration interface to be wired on the Windows build host,
//! where `onnxruntime` can be compiled and tested.
//!
//! Model artifacts are NOT downloaded or bundled here. See `MODEL_REGISTRY`
//! for pinned SHA-256 hashes and source URLs to verify before download.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Number of hand landmarks produced by MediaPipe-style models.
pub const NUM_LANDMARKS: usize = 21;

/// A single hand landmark in normalized image coordinates [0, 1].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HandLandmark {
    /// X coordinate (0 = left, 1 = right).
    pub x: f32,
    /// Y coordinate (0 = top, 1 = bottom).
    pub y: f32,
    /// Z coordinate (depth, relative to wrist; smaller = closer).
    pub z: f32,
}

/// A complete hand landmark set: 21 landmarks plus presence/handedness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandLandmarks {
    /// The 21 landmarks (wrist, thumb MCP/IP/MP/tip, index MCP/IP/MP/tip, etc.).
    pub landmarks: [HandLandmark; NUM_LANDMARKS],
    /// Probability that a hand is present (0.0 = absent, 1.0 = certain).
    pub presence: f32,
    /// Handedness: 1.0 = right hand, 0.0 = left hand (model-dependent convention).
    pub handedness: f32,
}

impl HandLandmarks {
    /// Create an empty (absent) hand detection.
    pub fn absent() -> Self {
        Self {
            landmarks: [HandLandmark { x: 0.0, y: 0.0, z: 0.0 }; NUM_LANDMARKS],
            presence: 0.0,
            handedness: 0.5,
        }
    }

    /// Index into the standard MediaPipe landmark ordering.
    /// Landmark indices:
    ///   0 = wrist
    ///   1-4 = thumb (CMC, MCP, IP, tip)
    ///   5-8 = index finger (MCP, IP, MP, tip)
    ///   9-12 = middle finger (MCP, IP, MP, tip)
    ///   13-16 = ring finger (MCP, IP, MP, tip)
    ///   17-20 = pinky finger (MCP, IP, MP, tip)
    pub const WRIST: usize = 0;
    pub const THUMB_CMC: usize = 1;
    pub const THUMB_MCP: usize = 2;
    pub const THUMB_IP: usize = 3;
    pub const THUMB_TIP: usize = 4;
    pub const INDEX_MCP: usize = 5;
    pub const INDEX_PIP: usize = 6;
    pub const INDEX_MID: usize = 7;
    pub const INDEX_TIP: usize = 8;
    pub const MIDDLE_MCP: usize = 9;
    pub const MIDDLE_PIP: usize = 10;
    pub const MIDDLE_MID: usize = 11;
    pub const MIDDLE_TIP: usize = 12;
    pub const RING_MCP: usize = 13;
    pub const RING_PIP: usize = 14;
    pub const RING_MID: usize = 15;
    pub const RING_TIP: usize = 16;
    pub const PINKY_MCP: usize = 17;
    pub const PINKY_PIP: usize = 18;
    pub const PINKY_MID: usize = 19;
    pub const PINKY_TIP: usize = 20;
}

/// The five NEXUS gestures, plus "none" (no recognized gesture).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Gesture {
    /// No hand detected or no gesture recognized.
    None,
    /// Closed fist — grab/select content or enter sharing mode.
    ClosedFist,
    /// Open palm — release or initiate the selected sharing workflow.
    OpenPalm,
    /// Pointing — select a destination device in the interface.
    Pointing,
    /// Pinch — confirm the selected device or action.
    Pinch,
    /// Swipe — navigate between devices or interface elements.
    Swipe,
}

impl Gesture {
    /// Human-readable name for UI display.
    pub fn label(self) -> &'static str {
        match self {
            Gesture::None => "None",
            Gesture::ClosedFist => "Closed Fist",
            Gesture::OpenPalm => "Open Palm",
            Gesture::Pointing => "Pointing",
            Gesture::Pinch => "Pinch",
            Gesture::Swipe => "Swipe",
        }
    }

    /// Whether this gesture requires a clear, stable hand detection.
    pub fn requires_hand(self) -> bool {
        matches!(
            self,
            Gesture::ClosedFist
                | Gesture::OpenPalm
                | Gesture::Pointing
                | Gesture::Pinch
                | Gesture::Swipe
        )
    }
}

/// The result of a single recognition pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GestureRecognitionResult {
    /// The recognized gesture.
    pub gesture: Gesture,
    /// Confidence score (0.0 = uncertain, 1.0 = certain).
    pub confidence: f32,
    /// Timestamp in milliseconds since UNIX epoch.
    pub timestamp_ms: u64,
}

/// Current time in milliseconds since UNIX epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Configuration for the gesture recognition pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GestureConfig {
    /// Minimum confidence (0.0-1.0) required to accept a gesture.
    pub confidence_threshold: f32,
    /// Minimum duration (ms) a gesture must be stable before emission.
    pub stabilization_ms: u64,
    /// Cooldown period (ms) after emitting a gesture before re-emitting.
    pub cooldown_ms: u64,
    /// Sensitivity multiplier (1.0 = default; higher = more sensitive).
    pub sensitivity: f32,
    /// Maximum distance (normalized) for pinch detection (thumb tip to index tip).
    pub pinch_max_distance: f32,
    /// Minimum distance (normalized) for open-palm detection (spread of fingertips).
    pub open_palm_min_spread: f32,
    /// Minimum pointing angle deviation from horizontal/vertical axis (radians).
    pub pointing_angle_tolerance: f32,
}

impl Default for GestureConfig {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.7,
            stabilization_ms: 300,
            cooldown_ms: 1000,
            sensitivity: 1.0,
            pinch_max_distance: 0.05,
            open_palm_min_spread: 0.15,
            pointing_angle_tolerance: 0.4,
        }
    }
}

/// Temporal state for a single gesture: tracks consecutive frames and last emission.
#[derive(Debug, Clone)]
struct GestureStabilityTracker {
    gesture: Gesture,
    consecutive_frames: u32,
    last_emitted: Option<Instant>,
}

/// The gesture recognition engine.
///
/// Combines raw landmark input with temporal stabilization to produce
/// reliable gesture events. The ONNX model integration point is
/// `classify_from_landmarks()` — currently rule-based, replaceable with
/// ONNX Runtime inference on the Windows build.
#[derive(Debug)]
pub struct GestureRecognizer {
    config: GestureConfig,
    tracker: GestureStabilityTracker,
    history: VecDeque<GestureRecognitionResult>,
    max_history: usize,
}

impl GestureRecognizer {
    /// Create a new recognizer with default configuration.
    pub fn new() -> Self {
        Self::with_config(GestureConfig::default())
    }

    /// Create a new recognizer with custom configuration.
    pub fn with_config(config: GestureConfig) -> Self {
        Self {
            config,
            tracker: GestureStabilityTracker {
                gesture: Gesture::None,
                consecutive_frames: 0,
                last_emitted: None,
            },
            history: VecDeque::new(),
            max_history: 60, // ~2 seconds at 30 FPS
        }
    }

    /// Process a new hand landmark detection and return the stabilized gesture.
    ///
    /// Returns `Some(result)` when a gesture has been stabilized and emitted.
    /// Returns `None` when no gesture change is ready to report.
    pub fn update(&mut self, landmarks: Option<&HandLandmarks>) -> Option<GestureRecognitionResult> {
        let now = Instant::now();
        let now_ms = now_ms();
        let raw = self.classify(landmarks, now_ms);

        // Update history
        self.history.push_back(raw.clone());
        if self.history.len() > self.max_history {
            self.history.pop_front();
        }

        // Temporal stabilization: require consecutive frames of the same gesture
        if raw.gesture == self.tracker.gesture {
            self.tracker.consecutive_frames += 1;
        } else {
            self.tracker.gesture = raw.gesture;
            self.tracker.consecutive_frames = 1;
        }

        // Check cooldown
        let cooldown_elapsed = self
            .tracker
            .last_emitted
            .map_or(true, |last| now.duration_since(last) >= Duration::from_millis(self.config.cooldown_ms));

        // Check stabilization duration
        let stabilized = self.tracker.consecutive_frames
            >= self.required_consecutive_frames();

        if stabilized && raw.gesture != Gesture::None && cooldown_elapsed {
            self.tracker.last_emitted = Some(now);
            self.tracker.consecutive_frames = 0; // reset after emission
            return Some(GestureRecognitionResult {
                gesture: raw.gesture,
                confidence: raw.confidence,
                timestamp_ms: now_ms,
            });
        }

        None
    }

    /// Minimum consecutive frames required for stabilization, derived from
    /// stabilization_ms assuming ~30 FPS input.
    fn required_consecutive_frames(&self) -> u32 {
        let fps = 30.0;
        let frames = (self.config.stabilization_ms as f32 / 1000.0) * fps;
        frames.max(1.0) as u32
    }

    /// Classify a hand detection into a gesture using rule-based heuristics.
    ///
    /// This is the ONNX integration point: on Windows, replace this with
    /// ONNX Runtime inference using the model in `MODEL_REGISTRY`.
    fn classify(&self, landmarks: Option<&HandLandmarks>, now_ms: u64) -> GestureRecognitionResult {
        let Some(lm) = landmarks else {
            return GestureRecognitionResult {
                gesture: Gesture::None,
                confidence: 0.0,
                timestamp_ms: now_ms,
            };
        };

        // Require minimum hand presence confidence
        if lm.presence < self.config.confidence_threshold {
            return GestureRecognitionResult {
                gesture: Gesture::None,
                confidence: lm.presence,
                timestamp_ms: now_ms,
            };
        }

        // Pinch: thumb tip and index tip close together
        let pinch_dist = distance(lm.landmarks[HandLandmarks::THUMB_TIP], lm.landmarks[HandLandmarks::INDEX_TIP]);
        if pinch_dist < self.config.pinch_max_distance * self.config.sensitivity {
            return GestureRecognitionResult {
                gesture: Gesture::Pinch,
                confidence: 1.0 - (pinch_dist / self.config.pinch_max_distance).clamp(0.0, 1.0),
                timestamp_ms: now_ms,
            };
        }

        // Open palm: fingertips spread apart (all four finger tips far from wrist)
        let wrist = lm.landmarks[HandLandmarks::WRIST];
        let fingertip_spread = [
            lm.landmarks[HandLandmarks::INDEX_TIP],
            lm.landmarks[HandLandmarks::MIDDLE_TIP],
            lm.landmarks[HandLandmarks::RING_TIP],
            lm.landmarks[HandLandmarks::PINKY_TIP],
        ]
        .iter()
        .map(|tip| distance(wrist, *tip))
        .sum::<f32>()
        / 4.0;
        if fingertip_spread > self.config.open_palm_min_spread {
            return GestureRecognitionResult {
                gesture: Gesture::OpenPalm,
                confidence: (fingertip_spread / (self.config.open_palm_min_spread * 2.0)).clamp(0.0, 1.0),
                timestamp_ms: now_ms,
            };
        }

        // Closed fist: all fingertips close to wrist / palm center
        let fist_spread = [
            lm.landmarks[HandLandmarks::INDEX_TIP],
            lm.landmarks[HandLandmarks::MIDDLE_TIP],
            lm.landmarks[HandLandmarks::RING_TIP],
            lm.landmarks[HandLandmarks::PINKY_TIP],
        ]
        .iter()
        .map(|tip| distance(wrist, *tip))
        .sum::<f32>()
        / 4.0;
        if fist_spread < 0.08 * self.config.sensitivity {
            return GestureRecognitionResult {
                gesture: Gesture::ClosedFist,
                confidence: 1.0 - (fist_spread / 0.08).clamp(0.0, 1.0),
                timestamp_ms: now_ms,
            };
        }

        // Pointing: index finger extended, others curled, index pointing roughly horizontally
        let index_extended = distance(
            lm.landmarks[HandLandmarks::INDEX_MCP],
            lm.landmarks[HandLandmarks::INDEX_TIP],
        ) > 0.12;
        let others_curled = [
            HandLandmarks::MIDDLE_TIP,
            HandLandmarks::RING_TIP,
            HandLandmarks::PINKY_TIP,
        ]
        .iter()
        .all(|&tip_idx| {
            distance(
                lm.landmarks[HandLandmarks::WRIST],
                lm.landmarks[tip_idx],
            ) < 0.10
        });
        if index_extended && others_curled {
            let dx = lm.landmarks[HandLandmarks::INDEX_TIP].x
                - lm.landmarks[HandLandmarks::INDEX_MCP].x;
            let dy = lm.landmarks[HandLandmarks::INDEX_TIP].y
                - lm.landmarks[HandLandmarks::INDEX_MCP].y;
            let angle = dy.atan2(dx).abs();
            if angle < self.config.pointing_angle_tolerance
                || (angle - std::f32::consts::PI).abs() < self.config.pointing_angle_tolerance
            {
                return GestureRecognitionResult {
                    gesture: Gesture::Pointing,
                    confidence: 0.8,
                    timestamp_ms: now_ms,
                };
            }
        }

        // Swipe: detected from rapid landmark movement across frames
        // (requires history; simplified here — full implementation compares
        //  wrist position deltas over time)
        if let Some(prev) = self.history.back() {
            // This is a placeholder; real swipe detection needs wrist velocity
            let _ = prev;
        }

        GestureRecognitionResult {
            gesture: Gesture::None,
            confidence: lm.presence,
            timestamp_ms: now_ms,
        }
    }

    /// Get the current configuration.
    pub fn config(&self) -> &GestureConfig {
        &self.config
    }

    /// Update the configuration.
    pub fn set_config(&mut self, config: GestureConfig) {
        self.config = config;
    }

    /// Reset the stabilization tracker (e.g., when the hand leaves the frame).
    pub fn reset(&mut self) {
        self.tracker = GestureStabilityTracker {
            gesture: Gesture::None,
            consecutive_frames: 0,
            last_emitted: None,
        };
        self.history.clear();
    }
}

/// Euclidean distance between two landmarks.
fn distance(a: HandLandmark, b: HandLandmark) -> f32 {
    let dx = a.x - b.x;
    let dy = a.y - b.y;
    let dz = a.z - b.z;
    (dx * dx + dy * dy + dz * dz).sqrt()
}

/// Errors that can occur during gesture recognition.
#[derive(Debug, thiserror::Error)]
pub enum GestureError {
    #[error("Model not loaded: {0}")]
    ModelNotLoaded(String),
    #[error("Inference failed: {0}")]
    InferenceFailed(String),
    #[error("Invalid landmarks: {0}")]
    InvalidLandmarks(String),
}

/// Integration interface for ONNX Runtime model inference.
///
/// On the Windows build, implement this trait using `onnxruntime` crate
/// to load the model from `MODEL_REGISTRY` and run inference on hand landmarks.
pub trait GestureModel: Send + Sync {
    /// Run inference on hand landmarks and return gesture scores.
    fn classify(&self, landmarks: &[HandLandmark; NUM_LANDMARKS]) -> Result<[f32; 6], GestureError>;
}

/// Pinned model registry for gesture recognition models.
///
/// These hashes must be verified before downloading any model file.
/// Models are NOT downloaded or bundled by this crate.
pub struct ModelRegistry;

impl ModelRegistry {
    /// Candidate 1: anira-project/mediapipe-gesture-recognizer (recommended)
    pub const ANIRA_MODEL: ModelInfo = ModelInfo {
        name: "anira-project/mediapipe-gesture-recognizer",
        source_url: "https://huggingface.co/anira-project/mediapipe-gesture-recognizer/resolve/14874fcf482efe91a72638d8567da5279112a925/onnx/",
        license: "Apache-2.0",
        pinned_revision: "14874fcf482efe91a72638d8567da5279112a925",
        files: &[
            ModelFile {
                name: "hand_detector.onnx",
                sha256: "431501d81309306a0526d333df5ff23eccb4e01987bc20d19c56e47a001f2873",
                size_bytes: 4_589_448,
            },
            ModelFile {
                name: "hand_landmarks_detector.onnx",
                sha256: "b4ac6e8ad824556264bd2e76141881904beeab80b63c9de56449dedbadf23471",
                size_bytes: 10_903_281,
            },
            ModelFile {
                name: "gesture_embedder.onnx",
                sha256: "b58c43055433d21c4075a0a5bdb9d641f418960dbbbf0a8673558a8b2ed6991e",
                size_bytes: 546_144,
            },
            ModelFile {
                name: "canned_gesture_classifier.onnx",
                sha256: "0878082b485c565b9d95ccd805bf2d83e9a7cebe198d7899f26094d626433cd4",
                size_bytes: 6_469,
            },
        ],
    };

    /// Candidate 2: yakhyo/mediapipe-hand-landmark-onnx (landmarks only, no built-in gestures)
    pub const YAKHYO_MODEL: ModelInfo = ModelInfo {
        name: "yakhyo/mediapipe-hand-landmark-onnx",
        source_url: "https://github.com/yakhyo/mediapipe-hand-landmark-onnx/releases/download/weights/",
        license: "Apache-2.0",
        pinned_revision: "main (1 commit, created 2026-07-28)",
        files: &[
            ModelFile {
                name: "palm_detection_full_Nx3x192x192.onnx",
                sha256: "42cbac27cd02625c823a3cefe833f60f945f89163ec2bf681f598c6ea26ffe41",
                size_bytes: 4_602_493,
            },
            ModelFile {
                name: "hand_landmark_full_Nx3x224x224.onnx",
                sha256: "0965b9c5babdddd961d406aa7af4868321e9ea0e1c30f1832d5f3be21f79023c",
                size_bytes: 10_914_166,
            },
        ],
    };
}

/// Metadata for a single model file.
pub struct ModelFile {
    pub name: &'static str,
    pub sha256: &'static str,
    pub size_bytes: u64,
}

/// Metadata for a model source.
pub struct ModelInfo {
    pub name: &'static str,
    pub source_url: &'static str,
    pub license: &'static str,
    pub pinned_revision: &'static str,
    pub files: &'static [ModelFile],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_landmark(x: f32, y: f32, z: f32) -> HandLandmark {
        HandLandmark { x, y, z }
    }

    fn open_palm_hand() -> HandLandmarks {
        let mut landmarks = [HandLandmark { x: 0.5, y: 0.5, z: 0.0 }; NUM_LANDMARKS];
        // Wrist at center
        landmarks[HandLandmarks::WRIST] = make_landmark(0.5, 0.5, 0.0);
        // Fingertips spread outward (high spread from wrist)
        landmarks[HandLandmarks::INDEX_TIP] = make_landmark(0.5, 0.2, 0.0);
        landmarks[HandLandmarks::MIDDLE_TIP] = make_landmark(0.5, 0.15, 0.0);
        landmarks[HandLandmarks::RING_TIP] = make_landmark(0.5, 0.2, 0.0);
        landmarks[HandLandmarks::PINKY_TIP] = make_landmark(0.5, 0.25, 0.0);
        // Thumb tip close to index (not a pinch)
        landmarks[HandLandmarks::THUMB_TIP] = make_landmark(0.45, 0.45, 0.0);
        HandLandmarks {
            landmarks,
            presence: 0.95,
            handedness: 0.5,
        }
    }

    fn closed_fist_hand() -> HandLandmarks {
        let mut landmarks = [HandLandmark { x: 0.5, y: 0.5, z: 0.0 }; NUM_LANDMARKS];
        landmarks[HandLandmarks::WRIST] = make_landmark(0.5, 0.5, 0.0);
        // All fingertips close to wrist (closed fist)
        for &tip in &[
            HandLandmarks::INDEX_TIP,
            HandLandmarks::MIDDLE_TIP,
            HandLandmarks::RING_TIP,
            HandLandmarks::PINKY_TIP,
        ] {
            landmarks[tip] = make_landmark(0.52, 0.52, 0.0);
        }
        landmarks[HandLandmarks::THUMB_TIP] = make_landmark(0.48, 0.48, 0.0);
        HandLandmarks {
            landmarks,
            presence: 0.95,
            handedness: 0.5,
        }
    }

    fn pinch_hand() -> HandLandmarks {
        let mut landmarks = [HandLandmark { x: 0.5, y: 0.5, z: 0.0 }; NUM_LANDMARKS];
        landmarks[HandLandmarks::WRIST] = make_landmark(0.5, 0.5, 0.0);
        // Thumb tip and index tip very close together
        landmarks[HandLandmarks::THUMB_TIP] = make_landmark(0.51, 0.51, 0.0);
        landmarks[HandLandmarks::INDEX_TIP] = make_landmark(0.515, 0.515, 0.0);
        HandLandmarks {
            landmarks,
            presence: 0.95,
            handedness: 0.5,
        }
    }

    fn pointing_hand() -> HandLandmarks {
        let mut landmarks = [HandLandmark { x: 0.5, y: 0.5, z: 0.0 }; NUM_LANDMARKS];
        landmarks[HandLandmarks::WRIST] = make_landmark(0.5, 0.5, 0.0);
        // Index finger extended horizontally to the right
        landmarks[HandLandmarks::INDEX_MCP] = make_landmark(0.5, 0.5, 0.0);
        landmarks[HandLandmarks::INDEX_TIP] = make_landmark(0.7, 0.5, 0.0);
        // Other fingertips curled (moderately close to wrist, but not fist-close)
        for &tip in &[
            HandLandmarks::MIDDLE_TIP,
            HandLandmarks::RING_TIP,
            HandLandmarks::PINKY_TIP,
        ] {
            landmarks[tip] = make_landmark(0.55, 0.55, 0.0);
        }
        landmarks[HandLandmarks::THUMB_TIP] = make_landmark(0.48, 0.48, 0.0);
        HandLandmarks {
            landmarks,
            presence: 0.95,
            handedness: 0.5,
        }
    }

    #[test]
    fn open_palm_recognized() {
        let mut rec = GestureRecognizer::new();
        let mut result = None;
        for _ in 0..10 {
            result = rec.update(Some(&open_palm_hand()));
            if result.is_some() {
                break;
            }
        }
        let result = result.expect("Open palm not recognized after stabilization frames");
        assert_eq!(result.gesture, Gesture::OpenPalm);
        assert!(result.confidence > 0.0);
    }

    #[test]
    fn closed_fist_recognized() {
        let mut rec = GestureRecognizer::new();
        let mut result = None;
        for _ in 0..10 {
            result = rec.update(Some(&closed_fist_hand()));
            if result.is_some() {
                break;
            }
        }
        let result = result.expect("Closed fist not recognized after stabilization frames");
        assert_eq!(result.gesture, Gesture::ClosedFist);
    }

    #[test]
    fn pinch_recognized() {
        let mut rec = GestureRecognizer::with_config(GestureConfig {
            stabilization_ms: 0,
            pinch_max_distance: 0.1,
            ..Default::default()
        });
        let result = rec.update(Some(&pinch_hand())).expect("Pinch not recognized");
        assert_eq!(result.gesture, Gesture::Pinch);
    }

    #[test]
    fn pointing_recognized() {
        let mut rec = GestureRecognizer::with_config(GestureConfig {
            stabilization_ms: 0,
            ..Default::default()
        });
        let mut result = None;
        for _ in 0..10 {
            result = rec.update(Some(&pointing_hand()));
            if result.is_some() {
                break;
            }
        }
        let result = result.expect("Pointing not recognized after stabilization frames");
        assert_eq!(result.gesture, Gesture::Pointing);
    }

    #[test]
    fn no_hand_returns_none() {
        let mut rec = GestureRecognizer::new();
        let result = rec.update(None);
        assert!(result.is_none() || result.unwrap().gesture == Gesture::None);
    }

    #[test]
    fn low_presence_returns_none() {
        let mut rec = GestureRecognizer::new();
        let mut hand = open_palm_hand();
        hand.presence = 0.1;
        let result = rec.update(Some(&hand));
        assert!(result.is_none() || result.unwrap().gesture == Gesture::None);
    }

    #[test]
    fn cooldown_prevents_rapid_reemission() {
        let mut rec = GestureRecognizer::with_config(GestureConfig {
            cooldown_ms: 5000,
            stabilization_ms: 0,
            ..Default::default()
        });
        // First emission
        let first = rec.update(Some(&open_palm_hand()));
        assert!(first.is_some());
        // Immediate re-detection should be suppressed by cooldown
        let second = rec.update(Some(&open_palm_hand()));
        assert!(second.is_none());
    }

    #[test]
    fn confidence_threshold_rejects_low_confidence() {
        let mut rec = GestureRecognizer::with_config(GestureConfig {
            confidence_threshold: 0.9,
            stabilization_ms: 0,
            ..Default::default()
        });
        let mut hand = open_palm_hand();
        hand.presence = 0.5;
        let result = rec.update(Some(&hand));
        assert!(result.is_none() || result.unwrap().gesture == Gesture::None);
    }

    #[test]
    fn gesture_label() {
        assert_eq!(Gesture::ClosedFist.label(), "Closed Fist");
        assert_eq!(Gesture::OpenPalm.label(), "Open Palm");
        assert_eq!(Gesture::Pointing.label(), "Pointing");
        assert_eq!(Gesture::Pinch.label(), "Pinch");
        assert_eq!(Gesture::Swipe.label(), "Swipe");
        assert_eq!(Gesture::None.label(), "None");
    }

    #[test]
    fn model_registry_hashes_are_64_hex() {
        for file in ModelRegistry::ANIRA_MODEL.files {
            assert_eq!(file.sha256.len(), 64);
            assert!(file.sha256.chars().all(|c| c.is_ascii_hexdigit()));
        }
        for file in ModelRegistry::YAKHYO_MODEL.files {
            assert_eq!(file.sha256.len(), 64);
            assert!(file.sha256.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn model_registry_licenses_apache2() {
        assert_eq!(ModelRegistry::ANIRA_MODEL.license, "Apache-2.0");
        assert_eq!(ModelRegistry::YAKHYO_MODEL.license, "Apache-2.0");
    }

    #[test]
    fn reset_clears_tracker() {
        let mut rec = GestureRecognizer::new();
        rec.update(Some(&open_palm_hand()));
        rec.reset();
        // After reset, should start fresh
        let result = rec.update(None);
        assert!(result.is_none() || result.unwrap().gesture == Gesture::None);
    }
}
