#!/usr/bin/env python3
"""
Complete Flink Streaming + ML Pipeline for DDoS Detection
Kafka → ML (RF + IF ensemble) → PostgreSQL (network_events, alerts)
Hardened for invalid IPs / timestamps and fast batch inserts.
"""

import os
import sys
import json
import uuid
import logging
import argparse
import glob
from typing import Dict, Tuple, List, Optional
from datetime import datetime, timezone
import ipaddress

import joblib
import numpy as np
import pandas as pd
import psycopg2
from psycopg2.extras import execute_values

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# =============================================================================
# Utilities
# =============================================================================

def parse_ts(ts_val: Optional[str]) -> datetime:
    """Parse ISO-ish timestamp; fallback to now (UTC)."""
    if not ts_val:
        return datetime.now(timezone.utc)
    try:
        dt = pd.to_datetime(ts_val, utc=True, errors="coerce")
        if pd.isna(dt):
            return datetime.now(timezone.utc)
        # pandas returns Timestamp; convert to py datetime
        return dt.to_pydatetime()
    except Exception:
        return datetime.now(timezone.utc)

def sanitize_ip(ip_val: Optional[str]) -> Optional[str]:
    """Return valid IP string or None (to avoid inet parse errors)."""
    if not ip_val:
        return None
    s = str(ip_val).strip()
    if s.lower() in {"nan", "null", "none", ""}:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except Exception:
        return None


# =============================================================================
# ML DETECTOR (same logic as Spark wrapper)
# =============================================================================

class StreamingMLDetector:
    """ML detector for real-time DDoS detection"""

    def __init__(self, model_dir: str = "/app/models/"):
        self.model_dir = model_dir
        self.models: Dict[str, object] = {}
        self.scalers: Dict[str, object] = {}
        self.feature_names: List[str] = []
        self.prediction_count = 0
        self.load_models()

    def load_models(self):
        logger.info(f"Loading models from {self.model_dir}")
        rf_models = sorted(glob.glob(f"{self.model_dir}/random_forest_*.pkl"))
        if_models = sorted([f for f in glob.glob(f"{self.model_dir}/isolation_forest_*.pkl")
                            if "_scaler" not in f])

        # Random Forest
        if rf_models:
            rf_path = rf_models[-1]
            try:
                self.models["random_forest"] = joblib.load(rf_path)
                logger.info(f"Loaded Random Forest: {rf_path}")
                if hasattr(self.models["random_forest"], "feature_names_in_"):
                    self.feature_names = list(self.models["random_forest"].feature_names_in_)
                    logger.info(f"RF expects {len(self.feature_names)} features")
            except Exception as e:
                logger.error(f"Failed to load Random Forest: {e}")

        # Isolation Forest (+ optional scaler)
        if if_models:
            if_path = if_models[-1]
            try:
                self.models["isolation_forest"] = joblib.load(if_path)
                logger.info(f"Loaded Isolation Forest: {if_path}")
                scaler_path = if_path.replace(".pkl", "_scaler.pkl")
                if os.path.exists(scaler_path):
                    self.scalers["isolation_forest"] = joblib.load(scaler_path)
                    logger.info("Loaded IF scaler")
            except Exception as e:
                logger.error(f"Failed to load Isolation Forest: {e}")

        if not self.models:
            logger.warning("No models loaded! Falling back to rule-based detection")

    def extract_features(self, event: Dict) -> pd.DataFrame:
        df = pd.DataFrame([event])
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        feature_cols = [c for c in numeric_cols if c not in {"label", "is_attack"}]
        X = df[feature_cols].fillna(0).replace([np.inf, -np.inf], 0)

        if self.feature_names:
            for col in self.feature_names:
                if col not in X.columns:
                    X[col] = 0
            X = X[self.feature_names]
        return X

    def _predict_rf(self, X: pd.DataFrame) -> Tuple[bool, float]:
        if "random_forest" not in self.models:
            return False, 0.0
        try:
            m = self.models["random_forest"]
            pred = bool(m.predict(X)[0])
            proba = m.predict_proba(X)[0]
            conf = float(proba[1]) if len(proba) > 1 else float(proba[0])
            return pred, conf
        except Exception as e:
            logger.error(f"RF prediction failed: {e}")
            return False, 0.0

    def _predict_if(self, X: pd.DataFrame) -> Tuple[bool, float]:
        if "isolation_forest" not in self.models:
            return False, 0.0
        try:
            m = self.models["isolation_forest"]
            Xs = self.scalers["isolation_forest"].transform(X) if "isolation_forest" in self.scalers else X.values
            score = float(m.decision_function(Xs)[0])     # negative ≈ anomalous
            pred = int(m.predict(Xs)[0])                  # -1 anomalous, 1 normal
            return (pred == -1), score
        except Exception as e:
            logger.error(f"IF prediction failed: {e}")
            return False, 0.0

    def _classify_attack_type(self, event: Dict, is_attack: bool) -> str:
        if not is_attack:
            return "NORMAL"
        protocol = (event.get("protocol") or "TCP").upper()
        dport = int(event.get("dest_port") or 0)
        flags = (event.get("flags") or "").upper()
        psize = int(event.get("packet_size") or 0)
        if "SYN" in flags and "ACK" not in flags:
            return "SYN_FLOOD"
        if protocol == "UDP" and dport == 53:
            return "DNS_AMPLIFICATION"
        if protocol == "UDP" and psize > 1000:
            return "UDP_FLOOD"
        if dport in (80, 443, 8080, 8443):
            return "HTTP_FLOOD"
        return "UNKNOWN_ATTACK"

    def _fallback(self, event: Dict) -> Dict:
        protocol = (event.get("protocol") or "TCP").upper()
        dport = int(event.get("dest_port") or 0)
        flags = (event.get("flags") or "").upper()
        psize = int(event.get("packet_size") or 0)
        is_attack, conf, atype = False, 0.0, "NORMAL"
        if "SYN" in flags and "ACK" not in flags:
            is_attack, conf, atype = True, 0.7, "SYN_FLOOD"
        elif protocol == "UDP" and psize > 1000:
            is_attack, conf, atype = True, 0.6, "UDP_FLOOD"
        elif dport in (80, 443) and psize > 500:
            is_attack, conf, atype = True, 0.5, "HTTP_FLOOD"
        return {
            "detected_attack": is_attack,
            "confidence": conf,
            "anomaly_score": -1.0 if is_attack else 0.0,
            "severity": "MEDIUM" if is_attack else "LOW",
            "attack_type": atype,
        }

    def predict(self, event: Dict) -> Dict:
        self.prediction_count += 1
        try:
            X = self.extract_features(event)
        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")
            return self._fallback(event)

        rf_attack, rf_conf = self._predict_rf(X)
        if_anom, if_score = self._predict_if(X)
        is_attack = rf_attack or if_anom

        if is_attack:
            if_conf = max(0.0, -float(if_score))  # normalize negative score → [0, +)
            ensemble_conf = 0.7 * rf_conf + 0.3 * if_conf
        else:
            ensemble_conf = rf_conf

        if ensemble_conf >= 0.9:
            sev = "CRITICAL"
        elif ensemble_conf >= 0.7:
            sev = "HIGH"
        elif ensemble_conf >= 0.5:
            sev = "MEDIUM"
        else:
            sev = "LOW"

        atype = self._classify_attack_type(event, is_attack)
        return {
            "detected_attack": is_attack,
            "confidence": float(ensemble_conf),
            "anomaly_score": float(if_score),
            "severity": sev,
            "attack_type": atype,
        }


# =============================================================================
# DB + Kafka
# =============================================================================

def create_pg_connection(cfg):
    return psycopg2.connect(
        host=cfg["host"], port=cfg["port"], database=cfg["database"],
        user=cfg["user"], password=cfg["password"]
    )

def process_batch(batch: List[str], detector: StreamingMLDetector, conn) -> None:
    """Process events batch; write to ddos.network_events and ddos.alerts in bulk."""
    if not batch:
        return

    events_rows = []
    alerts_rows = []

    for raw in batch:
        try:
            event = json.loads(raw)
        except Exception:
            continue

        # typed/sanitized fields
        ts = parse_ts(event.get("timestamp"))
        src_ip = sanitize_ip(event.get("source_ip"))
        dst_ip = sanitize_ip(event.get("dest_ip"))
        s_port = event.get("source_port")
        d_port = event.get("dest_port")
        proto = event.get("protocol")
        psize = event.get("packet_size")
        ttl = event.get("ttl")
        flags = event.get("flags")
        rtt = event.get("response_time_ms")
        bytes_sent = event.get("bytes_sent", 0) or 0
        bytes_recv = event.get("bytes_received", 0) or 0
        pkts_sent = event.get("packets_sent", 0) or 0
        pkts_recv = event.get("packets_received", 0) or 0

        det = detector.predict(event)

        # network_events row (match schema incl. new columns)
        events_rows.append((
            ts, src_ip, dst_ip, s_port, d_port, proto, psize, ttl, flags, rtt,
            event.get("country"), event.get("service"),
            bytes_sent, bytes_recv, pkts_sent, pkts_recv,
            event.get("session_id"),
            det["detected_attack"], det["attack_type"],
            det["confidence"], det["anomaly_score"]
        ))

        if det["detected_attack"]:
            alerts_rows.append((
                str(uuid.uuid4()),                 # alert_id (required)
                ts, src_ip, dst_ip,
                det["attack_type"], det["severity"],
                det["confidence"], det["anomaly_score"],
                1,                                 # requests_per_minute (placeholder)
                None,                              # unique_ports
                f"{det['attack_type']} detected from {src_ip} to {dst_ip}",
                "NEW"                              # status
            ))

    try:
        cur = conn.cursor()

        # ddos.network_events
        execute_values(
            cur,
            """
            INSERT INTO ddos.network_events
            (timestamp, source_ip, dest_ip, source_port, dest_port, protocol,
             packet_size, ttl, flags, response_time_ms, country, service,
             bytes_sent, bytes_received, packets_sent, packets_received,
             session_id, is_attack, attack_type, confidence, anomaly_score)
            VALUES %s
            """,
            events_rows,
            page_size=500
        )

        # ddos.alerts
        if alerts_rows:
            execute_values(
                cur,
                """
                INSERT INTO ddos.alerts
                (alert_id, timestamp, source_ip, dest_ip, attack_type, severity,
                 confidence, anomaly_score, requests_per_minute, unique_ports,
                 message, status)
                VALUES %s
                """,
                alerts_rows,
                page_size=500
            )

        conn.commit()
        logger.info(f"Processed {len(events_rows)} events, {len(alerts_rows)} alerts")

    except Exception as e:
        logger.error(f"Error writing batch: {e}")
        conn.rollback()


def main():
    parser = argparse.ArgumentParser(description="Flink-Style Streaming DDoS Detection (Kafka→PG)")
    parser.add_argument("--kafka-bootstrap", default="kafka:9092")
    parser.add_argument("--kafka-topic", default="network-traffic")
    parser.add_argument("--pg-host", default="postgres")
    parser.add_argument("--pg-port", default="5432")
    parser.add_argument("--pg-database", default="ddos")
    parser.add_argument("--pg-user", default="ddos_app")
    parser.add_argument("--pg-password", default="ddos_pass")
    parser.add_argument("--model-dir", default="/app/models")
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("Starting Kafka consumer + ML + PostgreSQL writer")
    logger.info("=" * 60)

    detector = StreamingMLDetector(model_dir=args.model_dir)

    pg_cfg = {
        "host": args.pg_host,
        "port": args.pg_port,
        "database": args.pg_database,
        "user": args.pg_user,
        "password": args.pg_password,
    }
    conn = create_pg_connection(pg_cfg)
    logger.info(f"Connected to PostgreSQL: {args.pg_host}/{args.pg_database}")

    from kafka import KafkaConsumer
    consumer = KafkaConsumer(
        args.kafka_topic,
        bootstrap_servers=args.kafka_bootstrap,
        auto_offset_reset="latest",
        enable_auto_commit=True,
        group_id="flink-ddos-detector",
        value_deserializer=lambda x: x.decode("utf-8"),
        max_poll_records=args.batch_size,
    )

    logger.info(f"Reading from Kafka: {args.kafka_bootstrap}/{args.kafka_topic}")
    logger.info("Press Ctrl+C to stop...")

    batch: List[str] = []

    try:
        for msg in consumer:
            batch.append(msg.value)
            if len(batch) >= args.batch_size:
                process_batch(batch, detector, conn)
                batch = []
    except KeyboardInterrupt:
        logger.info("Shutting down...")
    finally:
        if batch:
            process_batch(batch, detector, conn)
        consumer.close()
        conn.close()
        logger.info("Pipeline stopped")


if __name__ == "__main__":
    main()
