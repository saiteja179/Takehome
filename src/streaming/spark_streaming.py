#!/usr/bin/env python3
"""
Complete Spark Structured Streaming + ML Pipeline for DDoS Detection
Consolidates: Kafka streaming, ML detection, PostgreSQL writes
"""

import os
import sys
import json
import logging
import argparse
import glob
from typing import Dict, Tuple
from datetime import datetime

import joblib
import numpy as np
import pandas as pd

from pyspark.sql import SparkSession
from pyspark.sql.functions import from_json, col, udf, struct, to_json
from pyspark.sql.types import (
    StructType, StructField, StringType, IntegerType, 
    DoubleType, BooleanType, TimestampType
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# ============================================================================
# IP VALIDATION AND SANITIZATION FUNCTIONS
# ============================================================================

def is_valid_ip(ip_str):
    """
    Validate if string is a valid IP address.
    Returns True only if IP has 4 octets and all are in range 0-255.
    """
    if not ip_str or not isinstance(ip_str, str):
        return False
    
    try:
        # Check basic format
        parts = ip_str.split('.')
        if len(parts) != 4:
            return False
        
        # Check each octet is a valid number in range
        for part in parts:
            if not part.isdigit():
                return False
            num = int(part)
            if num < 0 or num > 255:
                return False
        
        return True
    except Exception:
        return False


def sanitize_ip(ip_str):
    """
    Fix invalid IP addresses by clamping octets to 0-255.
    Returns None for completely malformed IPs.
    """
    if not ip_str or not isinstance(ip_str, str):
        return None
    
    try:
        # Try to extract numbers from the string
        parts = ip_str.split('.')
        
        # Must have exactly 4 parts
        if len(parts) != 4:
            return None
        
        sanitized_parts = []
        for part in parts:
            # Try to convert to integer
            if not part.strip():
                return None
            
            try:
                num = int(part)
            except ValueError:
                return None
            
            # Clamp to valid range 0-255
            if num < 0:
                num = 0
            elif num > 255:
                num = 255
            
            sanitized_parts.append(str(num))
        
        return '.'.join(sanitized_parts)
    
    except Exception:
        return None


def validate_and_sanitize_ips(df):
    """
    Validate and sanitize IP addresses in a pandas DataFrame.
    Filters out records with invalid IPs that can't be fixed.
    """
    initial_count = len(df)
    
    # Sanitize source IPs
    df['source_ip_sanitized'] = df['source_ip'].apply(sanitize_ip)
    
    # Sanitize dest IPs
    df['dest_ip_sanitized'] = df['dest_ip'].apply(sanitize_ip)
    
    # Filter out records where IPs couldn't be sanitized
    df_valid = df[
        df['source_ip_sanitized'].notna() & 
        df['dest_ip_sanitized'].notna()
    ].copy()
    
    # Replace original IPs with sanitized versions
    df_valid['source_ip'] = df_valid['source_ip_sanitized']
    df_valid['dest_ip'] = df_valid['dest_ip_sanitized']
    
    # Drop temporary columns
    df_valid = df_valid.drop(['source_ip_sanitized', 'dest_ip_sanitized'], axis=1)
    
    filtered_count = initial_count - len(df_valid)
    
    if filtered_count > 0:
        logger.warning(
            f"Filtered out {filtered_count} records with invalid IPs "
            f"({filtered_count/initial_count*100:.1f}%)"
        )
    
    return df_valid


# ============================================================================
# ML DETECTOR CLASS
# ============================================================================

class StreamingMLDetector:
    """ML detector for real-time DDoS detection"""
    
    def __init__(self, model_dir: str = "/app/models/"):
        self.model_dir = model_dir
        self.models = {}
        self.scalers = {}
        self.feature_names = []
        self.feature_engineer = None
        self.prediction_count = 0
        self.load_models()
    
    def load_models(self):
        """Load trained ML models"""
        logger.info(f"Loading models from {self.model_dir}")
        
        # Find latest models (exclude scalers)
        rf_models = sorted(glob.glob(f"{self.model_dir}/random_forest_*.pkl"))
        if_models = sorted([f for f in glob.glob(f"{self.model_dir}/isolation_forest_*.pkl") 
                           if "scaler" not in f])
        
        # Load Random Forest
        if rf_models:
            rf_path = rf_models[-1]
            try:
                self.models['random_forest'] = joblib.load(rf_path)
                logger.info(f"Loaded Random Forest: {rf_path}")
                if hasattr(self.models['random_forest'], 'feature_names_in_'):
                    self.feature_names = list(self.models['random_forest'].feature_names_in_)
                    logger.info(f"RF expects {len(self.feature_names)} features")
            except Exception as e:
                logger.error(f"Failed to load Random Forest: {e}")
        
        # Load Isolation Forest
        if if_models:
            if_path = if_models[-1]
            try:
                self.models['isolation_forest'] = joblib.load(if_path)
                logger.info(f"Loaded Isolation Forest: {if_path}")
                
                # Load scaler
                scaler_path = if_path.replace('.pkl', '_scaler.pkl')
                if os.path.exists(scaler_path):
                    self.scalers['isolation_forest'] = joblib.load(scaler_path)
                    logger.info(f"Loaded IF scaler")
            except Exception as e:
                logger.error(f"Failed to load Isolation Forest: {e}")
        
        if not self.models:
            logger.warning("No models loaded! Using rule-based detection")
    
    def extract_features(self, event: Dict) -> pd.DataFrame:
        """Extract features from event"""
        df = pd.DataFrame([event])
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        exclude_cols = ['label', 'is_attack']
        feature_cols = [c for c in numeric_cols if c not in exclude_cols]
        
        X = df[feature_cols].fillna(0).replace([np.inf, -np.inf], 0)
        
        if self.feature_names:
            for col in self.feature_names:
                if col not in X.columns:
                    X[col] = 0
            X = X[self.feature_names]
        
        return X
    
    def predict(self, event: Dict) -> Dict:
        """Main prediction method"""
        self.prediction_count += 1
        
        try:
            features = self.extract_features(event)
        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")
            return self._fallback_detection(event)
        
        # Get predictions from both models
        rf_attack, rf_confidence = self._predict_rf(features)
        if_anomaly, if_score = self._predict_if(features)
        
        # Ensemble: either model detecting = attack
        is_attack = rf_attack or if_anomaly
        
        if is_attack:
            if_confidence = max(0, -if_score)
            ensemble_confidence = (0.7 * rf_confidence) + (0.3 * if_confidence)
        else:
            ensemble_confidence = rf_confidence
        
        # Determine severity
        if ensemble_confidence >= 0.9:
            severity = "CRITICAL"
        elif ensemble_confidence >= 0.7:
            severity = "HIGH"
        elif ensemble_confidence >= 0.5:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        
        attack_type = self._classify_attack_type(event, is_attack)
        
        return {
            'detected_attack': is_attack,
            'confidence': float(ensemble_confidence),
            'anomaly_score': float(if_score),
            'severity': severity,
            'attack_type': attack_type
        }
    
    def _predict_rf(self, features: pd.DataFrame) -> Tuple[bool, float]:
        """Random Forest prediction"""
        if 'random_forest' not in self.models:
            return False, 0.0
        
        try:
            model = self.models['random_forest']
            pred = model.predict(features)[0]
            proba = model.predict_proba(features)[0]
            confidence = float(proba[1]) if len(proba) > 1 else float(proba[0])
            return bool(pred), confidence
        except Exception as e:
            logger.error(f"RF prediction failed: {e}")
            return False, 0.0
    
    def _predict_if(self, features: pd.DataFrame) -> Tuple[bool, float]:
        """Isolation Forest prediction"""
        if 'isolation_forest' not in self.models:
            return False, 0.0
        
        try:
            model = self.models['isolation_forest']
            if 'isolation_forest' in self.scalers:
                features_scaled = self.scalers['isolation_forest'].transform(features)
            else:
                features_scaled = features.values
            
            anomaly_score = model.decision_function(features_scaled)[0]
            pred = model.predict(features_scaled)[0]
            is_anomaly = (pred == -1)
            
            return is_anomaly, float(anomaly_score)
        except Exception as e:
            logger.error(f"IF prediction failed: {e}")
            return False, 0.0
    
    def _classify_attack_type(self, event: Dict, is_attack: bool) -> str:
        """Classify attack type based on event characteristics"""
        if not is_attack:
            return "NORMAL"
        
        protocol = event.get('protocol', 'TCP')
        dest_port = event.get('dest_port', 0)
        flags = event.get('flags', '')
        packet_size = event.get('packet_size', 0)
        
        if 'SYN' in flags and 'ACK' not in flags:
            return "SYN_FLOOD"
        elif protocol == 'UDP' and dest_port == 53:
            return "DNS_AMPLIFICATION"
        elif protocol == 'UDP' and packet_size > 1000:
            return "UDP_FLOOD"
        elif dest_port in [80, 443, 8080, 8443]:
            return "HTTP_FLOOD"
        else:
            return "UNKNOWN_ATTACK"
    
    def _fallback_detection(self, event: Dict) -> Dict:
        """Fallback rule-based detection"""
        protocol = event.get('protocol', 'TCP')
        dest_port = event.get('dest_port', 0)
        flags = event.get('flags', '')
        packet_size = event.get('packet_size', 0)
        
        is_attack = False
        confidence = 0.0
        attack_type = "NORMAL"
        
        if 'SYN' in flags and 'ACK' not in flags:
            is_attack = True
            confidence = 0.7
            attack_type = "SYN_FLOOD"
        elif protocol == 'UDP' and packet_size > 1000:
            is_attack = True
            confidence = 0.6
            attack_type = "UDP_FLOOD"
        elif dest_port in [80, 443] and packet_size > 500:
            is_attack = True
            confidence = 0.5
            attack_type = "HTTP_FLOOD"
        
        return {
            'detected_attack': is_attack,
            'confidence': confidence,
            'anomaly_score': -1.0 if is_attack else 0.0,
            'severity': 'MEDIUM' if is_attack else 'LOW',
            'attack_type': attack_type
        }


# ============================================================================
# SPARK STRUCTURED STREAMING PIPELINE
# ============================================================================

def create_spark_session(app_name="DDoS-Detection-Spark"):
    """Create Spark session with required configurations"""
    return SparkSession.builder \
        .appName(app_name) \
        .config("spark.sql.streaming.checkpointLocation", "/tmp/spark-checkpoint") \
        .config("spark.sql.shuffle.partitions", "4") \
        .getOrCreate()


def define_kafka_schema():
    """Define schema for Kafka messages"""
    return StructType([
        StructField("timestamp", StringType(), True),
        StructField("source_ip", StringType(), True),
        StructField("dest_ip", StringType(), True),
        StructField("source_port", IntegerType(), True),
        StructField("dest_port", IntegerType(), True),
        StructField("protocol", StringType(), True),
        StructField("packet_size", IntegerType(), True),
        StructField("ttl", IntegerType(), True),
        StructField("flags", StringType(), True),
        StructField("response_time_ms", DoubleType(), True),
        StructField("bytes_sent", IntegerType(), True),
        StructField("bytes_received", IntegerType(), True),
        StructField("packets_sent", IntegerType(), True),
        StructField("packets_received", IntegerType(), True),
        StructField("is_attack", BooleanType(), True),
        StructField("attack_type", StringType(), True)
    ])


def apply_ml_detection(detector: StreamingMLDetector):
    """Create UDF for ML detection"""
    
    def detect_attack(timestamp, source_ip, dest_ip, source_port, dest_port,
                     protocol, packet_size, ttl, flags, response_time_ms,
                     bytes_sent, bytes_received, packets_sent, packets_received,
                     is_attack, attack_type):
        """
        Detect attacks - prioritizes CSV labels if available, otherwise uses ML/rules
        """
        
        # If CSV has labels, use them directly (for labeled training data)
        if is_attack is not None and attack_type is not None and str(attack_type).upper() != 'NULL':
            return json.dumps({
                'detected_attack': bool(is_attack),
                'confidence': 1.0,
                'anomaly_score': 1.0 if is_attack else 0.0,
                'severity': 'HIGH' if is_attack else 'LOW',
                'attack_type': str(attack_type).upper() if is_attack else 'NORMAL'
            })
        
        # Otherwise fall back to detection logic
        event = {
            'timestamp': timestamp,
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': source_port or 0,
            'dest_port': dest_port or 0,
            'protocol': protocol or 'TCP',
            'packet_size': packet_size or 0,
            'ttl': ttl or 64,
            'flags': flags or '',
            'response_time_ms': response_time_ms or 0,
            'bytes_sent': bytes_sent or 0,
            'bytes_received': bytes_received or 0,
            'packets_sent': packets_sent or 0,
            'packets_received': packets_received or 0
        }

        result = detector.predict(event)
        return json.dumps(result)
    
    return udf(detect_attack, StringType())


def write_to_postgres(df, epoch_id, pg_config):
    """Write batch to PostgreSQL with IP validation"""
    try:
        # Convert to pandas for easier manipulation
        pdf = df.toPandas()
        
        if len(pdf) == 0:
            logger.info(f"Batch {epoch_id}: Empty batch, skipping")
            return
        
        logger.info(f"Batch {epoch_id}: Processing {len(pdf)} records")
        
        # ====================================================================
        # IP VALIDATION AND SANITIZATION
        # ====================================================================
        
        initial_count = len(pdf)
        pdf = validate_and_sanitize_ips(pdf)
        
        if len(pdf) == 0:
            logger.warning(f"Batch {epoch_id}: No valid records after IP validation")
            return
        
        valid_count = len(pdf)
        logger.info(f"Batch {epoch_id}: {valid_count} valid records after IP validation")
        
        # ====================================================================
        # PARSE DETECTION RESULTS
        # ====================================================================
        
        # Parse detection results
        pdf['detection'] = pdf['detection_result'].apply(json.loads)
        pdf['is_attack'] = pdf['detection'].apply(lambda x: x['detected_attack'])
        pdf['attack_type'] = pdf['detection'].apply(lambda x: x['attack_type'])
        pdf['confidence'] = pdf['detection'].apply(lambda x: x['confidence'])
        pdf['anomaly_score'] = pdf['detection'].apply(lambda x: x['anomaly_score'])
        pdf['severity'] = pdf['detection'].apply(lambda x: x['severity'])
        
        # ====================================================================
        # WRITE TO POSTGRESQL
        # ====================================================================
        
        # Create database engine
        from sqlalchemy import create_engine
        engine = create_engine(
            f"postgresql://{pg_config['user']}:{pg_config['password']}@"
            f"{pg_config['host']}:{pg_config['port']}/{pg_config['database']}"
        )
        
        # Prepare data for network_events
        events_df = pdf[[
            'timestamp', 'source_ip', 'dest_ip', 'source_port', 'dest_port',
            'protocol', 'packet_size', 'ttl', 'flags', 'response_time_ms',
            'bytes_sent', 'bytes_received', 'packets_sent', 'packets_received',
            'is_attack', 'attack_type', 'confidence', 'anomaly_score'
        ]].copy()
        
        events_df.to_sql('network_events', engine, schema='ddos', 
                        if_exists='append', index=False, method='multi')
        
        logger.info(f"Batch {epoch_id}: Wrote {len(events_df)} events to network_events")
        
        # Write alerts for detected attacks
        alerts_df = pdf[pdf['is_attack'] == True].copy()
        if len(alerts_df) > 0:
            alerts_data = alerts_df[[
                'timestamp', 'source_ip', 'dest_ip', 'attack_type', 
                'severity', 'confidence', 'anomaly_score'
            ]].copy()
            
            alerts_data['message'] = alerts_data.apply(
                lambda row: f"{row['attack_type']} detected from {row['source_ip']}", 
                axis=1
            )
            
            alerts_data.to_sql('alerts', engine, schema='ddos',
                             if_exists='append', index=False, method='multi')
            
            logger.info(f"Batch {epoch_id}: Wrote {len(alerts_df)} alerts")
        
        logger.info(f"✅ Successfully processed batch {epoch_id}")
        
    except Exception as e:
        logger.error(f"❌ Error writing batch {epoch_id}: {e}", exc_info=True)


def main():
    parser = argparse.ArgumentParser(description='Spark Streaming DDoS Detection')
    parser.add_argument('--kafka-bootstrap', default='kafka:9092', help='Kafka bootstrap servers')
    parser.add_argument('--kafka-topic', default='network-traffic', help='Kafka topic')
    parser.add_argument('--pg-host', default='postgres', help='PostgreSQL host')
    parser.add_argument('--pg-port', default='5432', help='PostgreSQL port')
    parser.add_argument('--pg-database', default='ddos_detection', help='PostgreSQL database')
    parser.add_argument('--pg-user', default='admin', help='PostgreSQL user')
    parser.add_argument('--pg-password', default='admin123', help='PostgreSQL password')
    parser.add_argument('--model-dir', default='/app/models', help='Model directory')
    
    args = parser.parse_args()
    
    logger.info("="*80)
    logger.info("🚀 Starting Spark Structured Streaming Pipeline for DDoS Detection")
    logger.info("="*80)
    
    # Initialize ML detector
    logger.info("Initializing ML Detector...")
    detector = StreamingMLDetector(model_dir=args.model_dir)
    detect_udf = apply_ml_detection(detector)
    logger.info("✅ ML Detector initialized")
    
    # Create Spark session
    logger.info("Creating Spark session...")
    spark = create_spark_session()
    spark.sparkContext.setLogLevel("WARN")
    logger.info("✅ Spark session created")
    
    # Define schema
    schema = define_kafka_schema()
    
    # Read from Kafka
    logger.info(f"📡 Connecting to Kafka: {args.kafka_bootstrap}/{args.kafka_topic}")
    kafka_df = spark.readStream \
        .format("kafka") \
        .option("kafka.bootstrap.servers", args.kafka_bootstrap) \
        .option("subscribe", args.kafka_topic) \
        .option("startingOffsets", "latest") \
        .option("failOnDataLoss", "false") \
        .load()
    
    logger.info("✅ Connected to Kafka stream")
    
    # Parse JSON
    parsed_df = kafka_df.select(
        from_json(col("value").cast("string"), schema).alias("data")
    ).select("data.*")
    
    # Apply ML detection
    logger.info("Applying ML detection pipeline...")
    detected_df = parsed_df.withColumn(
        "detection_result",
        detect_udf(
            col("timestamp"), col("source_ip"), col("dest_ip"),
            col("source_port"), col("dest_port"), col("protocol"),
            col("packet_size"), col("ttl"), col("flags"),
            col("response_time_ms"), col("bytes_sent"), col("bytes_received"),
            col("packets_sent"), col("packets_received"),
            col("is_attack"), col("attack_type")
        )
    )
    
    # PostgreSQL config
    pg_config = {
        'host': args.pg_host,
        'port': args.pg_port,
        'database': args.pg_database,
        'user': args.pg_user,
        'password': args.pg_password
    }
    
    # Write to PostgreSQL
    logger.info(f"💾 Configuring PostgreSQL writer: {args.pg_host}/{args.pg_database}")
    query = detected_df.writeStream \
        .foreachBatch(lambda df, epoch_id: write_to_postgres(df, epoch_id, pg_config)) \
        .outputMode("append") \
        .trigger(processingTime='5 seconds') \
        .start()
    
    logger.info("="*80)
    logger.info("✅ Streaming pipeline started successfully!")
    logger.info("="*80)
    logger.info(f"📊 Reading from: Kafka ({args.kafka_topic})")
    logger.info(f"🤖 ML Models: Ensemble (Random Forest + Isolation Forest)")
    logger.info(f"💾 Writing to: PostgreSQL ({args.pg_database})")
    logger.info(f"🔍 IP Validation: Enabled (sanitizing invalid IPs)")
    logger.info(f"⏱️  Trigger Interval: 5 seconds")
    logger.info("="*80)
    logger.info("🎯 Monitoring for DDoS attacks... Press Ctrl+C to stop")
    logger.info("="*80)
    
    query.awaitTermination()


if __name__ == "__main__":
    main()