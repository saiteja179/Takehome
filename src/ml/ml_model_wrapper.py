#!/usr/bin/env python3
"""
ML Model Wrapper for Real-time DDoS Detection
Handles model loading, feature extraction, and prediction for streaming pipelines
"""

import os
import sys
import glob
import logging
import warnings
from typing import Dict, Tuple
from datetime import datetime

import joblib
import numpy as np
import pandas as pd

# Fix import paths - add project root to sys.path
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, '..', '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

# Suppress scikit-learn version warnings
warnings.filterwarnings('ignore', category=UserWarning)
warnings.filterwarnings('ignore', message='.*Trying to unpickle estimator.*')

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class StreamingMLDetector:
    """
    Unified ML detector for streaming pipelines
    Supports both Isolation Forest (anomaly) and Random Forest (classification)
    """

    def __init__(self, model_dir: str = "models/"):
        """Initialize with models from directory"""
        self.model_dir = model_dir
        self.models: Dict[str, object] = {}
        self.scalers: Dict[str, object] = {}
        self.feature_names = []
        self.feature_engineer = None

        # Performance tracking
        self.prediction_count = 0
        self.load_models()

    def load_models(self):
        """Load all available models"""
        logger.info(f"Loading models from {self.model_dir}")

        # Find latest models by timestamp (exclude scaler files!)
        rf_models = sorted(glob.glob(os.path.join(self.model_dir, "random_forest_*.pkl")))

        # Get IF models but exclude scaler files
        all_if_files = glob.glob(os.path.join(self.model_dir, "isolation_forest_*.pkl"))
        if_models = sorted([f for f in all_if_files if "_scaler" not in os.path.basename(f)])

        fe_models = sorted(glob.glob(os.path.join(self.model_dir, "feature_engineer_*.pkl")))

        # Load Random Forest (classification)
        if rf_models:
            rf_path = rf_models[-1]
            try:
                self.models["random_forest"] = joblib.load(rf_path)
                logger.info(f"Loaded Random Forest: {rf_path}")

                # Get feature names from RF
                rf_model = self.models["random_forest"]
                if hasattr(rf_model, "feature_names_in_"):
                    self.feature_names = list(rf_model.feature_names_in_)
                    logger.info(f"Random Forest expects {len(self.feature_names)} features")
            except Exception as e:
                logger.error(f"Failed to load Random Forest: {e}")
                logger.warning(
                    "Models may have sklearn version incompatibility. "
                    "Consider retraining with: python src/ml/model_training.py --data network_traffic.csv"
                )

        # Load Isolation Forest (anomaly detection)
        if if_models:
            if_path = if_models[-1]
            try:
                self.models["isolation_forest"] = joblib.load(if_path)
                logger.info(f"Loaded Isolation Forest: {if_path}")
            except Exception as e:
                logger.error(f"Failed to load Isolation Forest: {e}")

            # Load corresponding scaler
            scaler_path = if_path.replace(".pkl", "_scaler.pkl")
            if os.path.exists(scaler_path):
                try:
                    self.scalers["isolation_forest"] = joblib.load(scaler_path)
                    logger.info(f"Loaded IF scaler: {scaler_path}")
                except Exception as e:
                    logger.warning(f"Failed to load IF scaler: {e}")

        # Load Feature Engineer (optional)
        if fe_models:
            fe_path = fe_models[-1]
            try:
                self.feature_engineer = joblib.load(fe_path)
                logger.info(f"Loaded Feature Engineer: {fe_path}")
            except ModuleNotFoundError as e:
                if "yaml" in str(e).lower():
                    logger.warning("Feature engineer requires PyYAML. Install with: pip install pyyaml")
                    logger.info("Will use basic feature extraction instead")
                    self.feature_engineer = None
                else:
                    logger.warning(f"Could not load feature engineer: {e}")
                    self.feature_engineer = None
            except Exception as e:
                logger.warning(f"Could not load feature engineer ({e}), will use basic features")
                self.feature_engineer = None
        else:
            logger.info("No feature engineer found, will use basic feature extraction")
            self.feature_engineer = None

        if not self.models:
            logger.warning("No models loaded! Falling back to rule-based detection")

    def extract_features(self, event: Dict) -> pd.DataFrame:
        """
        Extract features from a single event matching training format
        Returns DataFrame with one row
        """
        # Convert to DataFrame
        df = pd.DataFrame([event])

        # Use feature engineer if available
        if self.feature_engineer:
            try:
                # Engineer features (without aggregations for single event)
                df = self.feature_engineer.create_basic_features(df)
                # Encode categoricals
                df = self.feature_engineer.encode_categorical_features(df)
            except Exception as e:
                logger.debug(f"Feature engineering failed: {e}, using basic features")
                df = self._extract_basic_features(df)
        else:
            # Use basic feature extraction
            df = self._extract_basic_features(df)

        # Select numeric features
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        exclude_cols = ["label", "is_attack"]
        feature_cols = [c for c in numeric_cols if c not in exclude_cols]

        X = df[feature_cols].fillna(0).replace([np.inf, -np.inf], 0)

        # Align with training features if we have them
        if self.feature_names:
            # Add missing columns
            for col in self.feature_names:
                if col not in X.columns:
                    X[col] = 0

            # Select only training columns in correct order
            X = X[self.feature_names]

        return X

    def _extract_basic_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extract basic features without FeatureEngineer
        Fallback method when feature engineer can't be loaded
        """
        df = df.copy()

        # Time-based features (if timestamp present)
        if "timestamp" in df.columns:
            try:
                df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
                df["hour"] = df["timestamp"].dt.hour
                df["day_of_week"] = df["timestamp"].dt.dayofweek
                df["is_weekend"] = df["day_of_week"].isin([5, 6]).astype(int)
                df["hour_sin"] = np.sin(2 * np.pi * df["hour"] / 24)
                df["hour_cos"] = np.cos(2 * np.pi * df["hour"] / 24)
            except Exception:
                pass

        # Protocol features
        if "protocol" in df.columns:
            df["is_tcp"] = (df["protocol"] == "TCP").astype(int)
            df["is_udp"] = (df["protocol"] == "UDP").astype(int)
            df["is_icmp"] = (df["protocol"] == "ICMP").astype(int)

        # Port features
        if "dest_port" in df.columns:
            df["is_well_known_port"] = (df["dest_port"].fillna(-1) < 1024).astype(int)
            df["is_common_port"] = df["dest_port"].isin(
                [21, 22, 23, 25, 53, 80, 110, 443, 445, 3306, 8080]
            ).astype(int)

        # Flag features (cast to string first)
        if "flags" in df.columns:
            flags_str = df["flags"].astype(str)
            df["has_syn"] = flags_str.str.contains("SYN", na=False).astype(int)
            df["has_ack"] = flags_str.str.contains("ACK", na=False).astype(int)
            df["has_fin"] = flags_str.str.contains("FIN", na=False).astype(int)
            df["has_psh"] = flags_str.str.contains("PSH", na=False).astype(int)

        # Ratio features
        if "bytes_sent" in df.columns and "bytes_received" in df.columns:
            df["bytes_ratio"] = df["bytes_received"] / (df["bytes_sent"] + 1)
            df["bytes_total"] = df["bytes_sent"] + df["bytes_received"]

        if "packets_sent" in df.columns and "packets_received" in df.columns:
            df["packets_ratio"] = df["packets_received"] / (df["packets_sent"] + 1)

        # Size features
        if "packet_size" in df.columns:
            df["packet_size_log"] = np.log1p(df["packet_size"].fillna(0))
            df["is_small_packet"] = (df["packet_size"].fillna(0) < 100).astype(int)
            df["is_large_packet"] = (df["packet_size"].fillna(0) > 1000).astype(int)

        # Response time features
        if "response_time_ms" in df.columns:
            df["has_response"] = (df["response_time_ms"].fillna(0) > 0).astype(int)
            df["response_time_log"] = np.log1p(df["response_time_ms"].fillna(0))

        return df

    def predict_random_forest(self, features: pd.DataFrame) -> Tuple[bool, float]:
        """
        Random Forest prediction (classification)
        Returns: (is_attack: bool, confidence: float)
        """
        if "random_forest" not in self.models:
            return False, 0.0

        try:
            model = self.models["random_forest"]
            pred = model.predict(features)[0]

            # Get probability if available
            confidence = 0.0
            if hasattr(model, "predict_proba"):
                proba = model.predict_proba(features)[0]
                confidence = float(proba[1]) if len(proba) > 1 else float(proba[0])
            return bool(pred), confidence

        except Exception as e:
            logger.error(f"RF prediction failed: {e}")
            return False, 0.0

    def predict_isolation_forest(self, features: pd.DataFrame) -> Tuple[bool, float]:
        """
        Isolation Forest prediction (anomaly detection)
        Returns: (is_anomaly: bool, anomaly_score: float)
        """
        if "isolation_forest" not in self.models:
            return False, 0.0

        try:
            model = self.models["isolation_forest"]

            # Scale features if scaler available
            if "isolation_forest" in self.scalers:
                features_scaled = self.scalers["isolation_forest"].transform(features)
            else:
                features_scaled = features.values

            # Get anomaly score (negative = anomaly)
            anomaly_score = float(model.decision_function(features_scaled)[0])

            # Get prediction (-1 = anomaly, 1 = normal)
            pred = int(model.predict(features_scaled)[0])
            is_anomaly = pred == -1

            return is_anomaly, anomaly_score

        except Exception as e:
            logger.error(f"IF prediction failed: {e}")
            return False, 0.0

    @staticmethod
    def _bound_if_confidence(if_score: float) -> float:
        """
        Map IF decision_function (≈[-0.5, 0.5], negative = anomaly) to [0,1] confidence.
        Uses a smooth logistic transform centered near 0.
        """
        # more negative => higher confidence; clamp to avoid overflow
        x = max(min(-5.0 * if_score, 10.0), -10.0)  # scale & clip
        return float(1.0 / (1.0 + np.exp(-x)))

    def predict_ensemble(self, event: Dict) -> Dict:
        """
        Ensemble prediction combining both models
        Returns complete detection result
        """
        self.prediction_count += 1

        # Extract features
        try:
            features = self.extract_features(event)
        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")
            return self._fallback_detection(event)

        # Get predictions from both models
        rf_attack, rf_confidence = self.predict_random_forest(features)
        if_anomaly, if_score = self.predict_isolation_forest(features)

        # Ensemble logic: Either model detecting = attack
        is_attack = rf_attack or if_anomaly

        # Combined confidence: weight RF higher (0.7) since it's supervised
        if is_attack:
            if_confidence = self._bound_if_confidence(if_score) if if_anomaly else 0.0
            ensemble_confidence = (0.7 * rf_confidence) + (0.3 * if_confidence)
        else:
            ensemble_confidence = rf_confidence

        # Determine severity based on confidence
        if ensemble_confidence >= 0.9:
            severity = "CRITICAL"
        elif ensemble_confidence >= 0.7:
            severity = "HIGH"
        elif ensemble_confidence >= 0.5:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Classify attack type (enhanced logic)
        attack_type = self._classify_attack_type(event, is_attack)

        return {
            "detected_attack": is_attack,
            "confidence": float(ensemble_confidence),
            "anomaly_score": float(if_score),
            "severity": severity,
            "attack_type": attack_type,
            "model_predictions": {
                "random_forest": rf_attack,
                "rf_confidence": float(rf_confidence),
                "isolation_forest": if_anomaly,
                "if_anomaly_score": float(if_score),
            },
            "detector": "ml_ensemble",
            "detection_timestamp": datetime.now().isoformat(),
        }

    def _classify_attack_type(self, event: Dict, is_attack: bool) -> str:
        """Enhanced attack type classification"""
        if not is_attack:
            return "NORMAL"

        protocol = event.get("protocol", "TCP")
        dest_port = event.get("dest_port", 0) or 0
        flags = str(event.get("flags", "") or "")
        packet_size = event.get("packet_size", 0) or 0
        response_time = event.get("response_time_ms", 0) or 0
        bytes_sent = event.get("bytes_sent", 0) or 0
        bytes_received = event.get("bytes_received", 0) or 0

        # Calculate bytes ratio
        bytes_ratio = bytes_received / (bytes_sent + 1) if bytes_sent is not None else 0

        # SYN Flood
        if "SYN" in flags and "ACK" not in flags:
            if response_time == 0 and packet_size < 100:
                return "SYN_FLOOD"
            elif packet_size < 100:
                return "SYN_FLOOD"

        # DNS Amplification
        if protocol == "UDP" and dest_port == 53:
            if bytes_ratio > 10:
                return "DNS_AMPLIFICATION"
            elif bytes_ratio > 5:
                return "DNS_AMPLIFICATION"

        # UDP Flood
        if protocol == "UDP" and dest_port != 53:
            if packet_size > 1000:
                return "UDP_FLOOD"

        # HTTP Flood
        if dest_port in [80, 443, 8080, 8443]:
            if packet_size > 500 and protocol == "TCP":
                return "HTTP_FLOOD"

        # Slowloris
        if response_time > 5000 and packet_size < 500 and dest_port in [80, 443]:
            return "SLOWLORIS"

        return "UNKNOWN_ATTACK"

    def _fallback_detection(self, event: Dict) -> Dict:
        """Fallback to simple rule-based detection if ML fails"""
        logger.warning("Using fallback rule-based detection")

        protocol = event.get("protocol", "TCP")
        dest_port = event.get("dest_port", 0) or 0
        flags = str(event.get("flags", "") or "")
        packet_size = event.get("packet_size", 0) or 0

        is_attack = False
        confidence = 0.0
        attack_type = "NORMAL"

        # Simple rules
        if "SYN" in flags and "ACK" not in flags:
            is_attack = True
            confidence = 0.7
            attack_type = "SYN_FLOOD"
        elif protocol == "UDP" and packet_size > 1000:
            is_attack = True
            confidence = 0.6
            attack_type = "UDP_FLOOD"
        elif dest_port in [80, 443] and packet_size > 500:
            is_attack = True
            confidence = 0.5
            attack_type = "HTTP_FLOOD"

        return {
            "detected_attack": is_attack,
            "confidence": float(confidence),
            "anomaly_score": -1.0 if is_attack else 0.0,
            "severity": "MEDIUM" if is_attack else "LOW",
            "attack_type": attack_type,
            "model_predictions": {},
            "detector": "fallback_rules",
            "detection_timestamp": datetime.now().isoformat(),
        }

    def get_stats(self) -> Dict:
        """Get detector statistics"""
        return {
            "models_loaded": list(self.models.keys()),
            "total_predictions": self.prediction_count,
            "feature_count": len(self.feature_names),
        }

    # Simple convenience wrapper for callers
    def score_event(self, event: Dict) -> Dict:
        return self.predict_ensemble(event)


def test_detector():
    """Test the ML detector"""
    detector = StreamingMLDetector()

    # Test event
    test_event = {
        "timestamp": datetime.now().isoformat(),
        "source_ip": "192.168.1.100",
        "dest_ip": "10.0.1.1",
        "source_port": 54321,
        "dest_port": 80,
        "protocol": "TCP",
        "packet_size": 60,
        "ttl": 64,
        "flags": "SYN",
        "response_time_ms": 0,
        "bytes_sent": 60,
        "bytes_received": 0,
        "packets_sent": 1,
        "packets_received": 0,
    }

    result = detector.predict_ensemble(test_event)

    print("\n=== ML Detector Test ===")
    print(f"Attack Detected: {result['detected_attack']}")
    print(f"Confidence: {result['confidence']:.3f}")
    print(f"Anomaly Score: {result['anomaly_score']:.3f}")
    print(f"Severity: {result['severity']}")
    print(f"Attack Type: {result['attack_type']}")
    print(f"Model Predictions: {result['model_predictions']}")

    print(f"\nDetector Stats: {detector.get_stats()}")


if __name__ == "__main__":
    test_detector()
