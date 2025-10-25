from pyspark.sql import SparkSession, DataFrame
from pyspark.sql import functions as F
from pyspark.sql import types as T
import pandas as pd
import numpy as np
from datetime import datetime
import matplotlib
import matplotlib.pyplot as plt
import json
import logging
import argparse
import os
from builtins import round as py_round


# Ensure Matplotlib cache is writable inside containers
os.environ.setdefault("MPLCONFIGDIR", "/tmp/mplconfig")
os.makedirs(os.environ["MPLCONFIGDIR"], exist_ok=True)

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class BatchProcessor:
    """Batch processor for historical DDoS analysis"""

    def __init__(self, output_dir: str = "reports/"):
        """Initialize batch processor"""
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

        # Initialize Spark
        self.spark = (
            SparkSession.builder
            .appName("DDoSBatchAnalysis")
            .config("spark.sql.adaptive.enabled", "true")
            .config("spark.sql.adaptive.coalescePartitions.enabled", "true")
            .config("spark.sql.adaptive.skewJoin.enabled", "true")
            .config("spark.sql.shuffle.partitions", "200")
            .getOrCreate()
        )
        self.spark.sparkContext.setLogLevel("WARN")
        logger.info("Batch Processor initialized")

    def load_data(self, file_path: str) -> DataFrame:
        """Load network traffic data"""
        logger.info(f"Loading data from {file_path}...")

        df = (
            self.spark.read
            .option("header", "true")
            .option("inferSchema", "true")
            .option("multiLine", "true")
            .csv(file_path)
        )

        record_count = df.count()
        logger.info(f"Loaded {record_count:,} records")

        # Cache for better performance
        df.cache()
        return df

    def data_quality_assessment(self, df: DataFrame) -> dict:
        """Comprehensive data quality assessment"""
        logger.info("\n" + "="*60)
        logger.info("DATA QUALITY ASSESSMENT")
        logger.info("="*60)

        total_records = df.count()
        quality_report = {
            "total_records": total_records,
            "columns": len(df.columns),
            "null_counts": {},
            "data_types": {},
            "unique_values": {},
            "statistics": {}
        }

        # Null counts
        null_counts = {}
        for col_name in df.columns:
            null_count = df.filter(F.col(col_name).isNull()).count()
            null_pct = (null_count / total_records) * 100 if total_records else 0.0
            null_counts[col_name] = {
                "count": null_count,
                "percentage": round(float(null_pct), 2)
            }
            if null_count > 0:
                logger.info(f"  {col_name}: {null_count:,} nulls ({null_pct:.2f}%)")
        quality_report["null_counts"] = null_counts

        # Duplicates
        duplicate_count = total_records - df.dropDuplicates().count()
        duplicate_pct = (duplicate_count / total_records) * 100 if total_records else 0.0
        quality_report["duplicates"] = {
            "count": duplicate_count,
            "percentage": py_round(duplicate_pct, 2)
        }
        logger.info(f"\nDuplicate Records: {duplicate_count:,} ({duplicate_pct:.2f}%)")

        # Data types
        for field in df.schema.fields:
            quality_report["data_types"][field.name] = str(field.dataType)

        # Unique value counts for categorical fields
        categorical_fields = ['protocol', 'service', 'country', 'attack_type', 'flags']
        for field_name in categorical_fields:
            if field_name in df.columns:
                unique_count = df.select(field_name).distinct().count()
                quality_report["unique_values"][field_name] = unique_count
                logger.info(f"  Unique {field_name}: {unique_count}")

        # Numeric stats
        numeric_fields = ['packet_size', 'response_time_ms', 'bytes_sent', 'bytes_received']
        for field_name in numeric_fields:
            if field_name in df.columns:
                stats = df.select(
                    F.avg(field_name).alias("mean"),
                    F.stddev(field_name).alias("std"),
                    F.min(field_name).alias("min"),
                    F.max(field_name).alias("max")
                ).collect()[0]
                quality_report["statistics"][field_name] = {
                    "mean": float(stats["mean"]) if stats["mean"] is not None else 0.0,
                    "std": float(stats["std"]) if stats["std"] is not None else 0.0,
                    "min": float(stats["min"]) if stats["min"] is not None else 0.0,
                    "max": float(stats["max"]) if stats["max"] is not None else 0.0
                }
        return quality_report

    def clean_data(self, df: DataFrame) -> DataFrame:
        """Clean and preprocess data"""
        logger.info("\nCleaning data...")

        initial_count = df.count()

        # Remove nulls in critical fields
        df_clean = df.filter(F.col("source_ip").isNotNull() & F.col("timestamp").isNotNull())

        # Validate IP addresses (allow RFC1918 shortcuts too)
        ip_pattern = r'^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$'
        df_clean = df_clean.filter(
            (F.col("source_ip").rlike(ip_pattern) | F.col("source_ip").startswith("192.168.") | F.col("source_ip").startswith("10.") | F.col("source_ip").startswith("172.16.")) &
            (F.col("dest_ip").rlike(ip_pattern) | F.col("dest_ip").startswith("192.168.") | F.col("dest_ip").startswith("10.") | F.col("dest_ip").startswith("172.16."))
        )

        # Parse timestamp robustly (supports seconds + millis + micros)
        df_clean = df_clean.withColumn(
            "timestamp",
            F.coalesce(
                F.to_timestamp(F.col("timestamp"), "yyyy-MM-dd'T'HH:mm:ss.SSSSSS"),
                F.to_timestamp(F.col("timestamp"), "yyyy-MM-dd'T'HH:mm:ss.SSS"),
                F.to_timestamp(F.col("timestamp"), "yyyy-MM-dd'T'HH:mm:ss"),
                F.to_timestamp(F.col("timestamp"))  # fallback
            )
        ).filter(F.col("timestamp").isNotNull())

        # Fill missing values
        df_clean = df_clean.fillna({
            "response_time_ms": 0,
            "bytes_received": 0,
            "packets_received": 0,
            "country": "UNKNOWN",
            "service": "UNKNOWN",
            "flags": "",
            "protocol": "TCP",
            "ttl": 64,
            "attack_type": "normal"
        })

        # Remove duplicates
        df_clean = df_clean.dropDuplicates()

        # Handle outliers
        df_clean = df_clean.filter(
            (F.col("packet_size").isNull() | ((F.col("packet_size") > 0) & (F.col("packet_size") < 100000))) &
            (F.col("response_time_ms").isNull() | ((F.col("response_time_ms") >= 0) & (F.col("response_time_ms") < 100000)))
        )

        # Derived columns
        df_clean = (
            df_clean
            .withColumn("hour", F.hour(F.col("timestamp")))
            .withColumn("day_of_week", F.dayofweek(F.col("timestamp")))
            .withColumn("is_weekend", F.when(F.col("day_of_week").isin(1, 7), 1).otherwise(0))
        )

        df_clean.cache()
        final_count = df_clean.count()
        logger.info(f"Records after cleaning: {final_count:,} (removed {initial_count - final_count:,})")
        return df_clean

    def analyze_attack_patterns(self, df: DataFrame) -> dict:
        """Comprehensive attack pattern analysis"""
        logger.info("\n" + "="*60)
        logger.info("ATTACK PATTERN ANALYSIS")
        logger.info("="*60)

        analysis_results = {}
        total_records = df.count()

        if "is_attack" in df.columns:
            attack_records = df.filter(F.col("is_attack") == True).count()
        else:
            attack_records = df.filter(F.col("attack_type") != "normal").count()

        normal_records = total_records - attack_records

        analysis_results["overall"] = {
            "total_records": total_records,
            "attack_records": attack_records,
            "normal_records": normal_records,
            "attack_percentage": py_round((attack_records / total_records) * 100, 2) if total_records else 0.0
        }

        logger.info(f"Total Records: {total_records:,}")
        logger.info(f"Attack Records: {attack_records:,} ({(attack_records/total_records*100 if total_records else 0):.2f}%)")
        logger.info(f"Normal Records: {normal_records:,}")

        # Attack type distribution
        if "attack_type" in df.columns:
            logger.info("\nAttack Type Distribution:")
            attack_dist_rows = (
                df.filter(F.col("attack_type") != "normal")
                .groupBy("attack_type").count()
                .orderBy(F.col("count").desc()).collect()
            )
            analysis_results["attack_distribution"] = {}
            for row in attack_dist_rows:
                count = row["count"]
                pct = (count / attack_records) * 100 if attack_records else 0
                analysis_results["attack_distribution"][row["attack_type"]] = {
                    "count": count, "percentage": py_round(pct, 2)
                }
                logger.info(f"  {row['attack_type']}: {count:,} ({pct:.2f}%)")

        # Top attacking IPs
        logger.info("\nTop 10 Attacking Source IPs:")
        attacker_df = df.filter(
            (F.col("is_attack") == True) if "is_attack" in df.columns else (F.col("attack_type") != "normal")
        ).groupBy("source_ip").agg(
            F.count("*").alias("attack_count"),
            F.countDistinct("dest_ip").alias("targets"),
            F.countDistinct("dest_port").alias("unique_ports"),
            F.avg("packet_size").alias("avg_packet_size"),
            (F.collect_set("attack_type") if "attack_type" in df.columns else F.array().cast(T.ArrayType(T.StringType()))).alias("attack_types")
        ).orderBy(F.col("attack_count").desc()).limit(10)
        top_attackers = attacker_df.collect()

        analysis_results["top_attackers"] = []
        for row in top_attackers:
            analysis_results["top_attackers"].append({
                "ip": row["source_ip"],
                "attacks": row["attack_count"],
                "targets": row["targets"],
                "ports_scanned": row["unique_ports"],
                "avg_packet_size": py_round(row["avg_packet_size"], 2) if row["avg_packet_size"] is not None else 0.0,
                "attack_types": list(row["attack_types"]) if row["attack_types"] is not None else []
            })
            logger.info(f"  {row['source_ip']}: {row['attack_count']:,} attacks")

        # Most targeted services
        logger.info("\nMost Targeted Services:")
        targeted_services_rows = (
            df.filter((F.col("is_attack") == True) if "is_attack" in df.columns else (F.col("attack_type") != "normal"))
            .groupBy("service", "dest_port").count()
            .orderBy(F.col("count").desc()).limit(10).collect()
        )
        analysis_results["targeted_services"] = [{
            "service": r["service"], "port": r["dest_port"], "attack_count": r["count"]
        } for r in targeted_services_rows]
        for r in targeted_services_rows:
            logger.info(f"  {r['service']} (port {r['dest_port']}): {r['count']:,}")

        # Temporal patterns
        logger.info("\nTemporal Attack Patterns:")
        hourly_rows = (
            df.filter((F.col("is_attack") == True) if "is_attack" in df.columns else (F.col("attack_type") != "normal"))
            .groupBy("hour").agg(
                F.count("*").alias("attack_count"),
                F.countDistinct("source_ip").alias("unique_attackers")
            ).orderBy("hour").collect()
        )
        analysis_results["hourly_pattern"] = {r["hour"]: {
            "attacks": r["attack_count"], "unique_attackers": r["unique_attackers"]
        } for r in hourly_rows}
        if hourly_rows:
            peak_hour = max(hourly_rows, key=lambda x: x["attack_count"])
            logger.info(f"  Peak attack hour: {peak_hour['hour']}:00 with {peak_hour['attack_count']:,} attacks")

        # Geographic distribution
        if "country" in df.columns:
            logger.info("\nGeographic Distribution (Top 10):")
            geo_rows = (
                df.filter((F.col("is_attack") == True) if "is_attack" in df.columns else (F.col("attack_type") != "normal"))
                .groupBy("country").agg(
                    F.count("*").alias("attack_count"),
                    F.countDistinct("source_ip").alias("unique_ips")
                ).orderBy(F.col("attack_count").desc()).limit(10).collect()
            )
            analysis_results["geographic"] = [{
                "country": r["country"], "attacks": r["attack_count"], "unique_ips": r["unique_ips"]
            } for r in geo_rows]
            for r in geo_rows:
                logger.info(f"  {r['country']}: {r['attack_count']:,} attacks")

        return analysis_results

    def calculate_advanced_metrics(self, df: DataFrame) -> dict:
        """Calculate advanced metrics for analysis"""
        logger.info("\n" + "="*60)
        logger.info("ADVANCED METRICS")
        logger.info("="*60)

        metrics = {}

        # Traffic volume
        logger.info("\nTraffic Volume Analysis:")
        traffic = df.agg(
            F.sum("bytes_sent").alias("total_bytes_sent"),
            F.sum("bytes_received").alias("total_bytes_received"),
            F.avg("packet_size").alias("avg_packet_size"),
            F.stddev("packet_size").alias("std_packet_size"),
            F.min("packet_size").alias("min_packet_size"),
            F.max("packet_size").alias("max_packet_size")
        ).collect()[0]
        metrics["traffic_volume"] = {
            "total_bytes_sent": float(traffic["total_bytes_sent"]) if traffic["total_bytes_sent"] is not None else 0.0,
            "total_bytes_received": float(traffic["total_bytes_received"]) if traffic["total_bytes_received"] is not None else 0.0,
            "avg_packet_size": py_round(float(traffic["avg_packet_size"]), 2) if traffic["avg_packet_size"] is not None else 0.0,
            "std_packet_size": py_round(float(traffic["std_packet_size"]), 2) if traffic["std_packet_size"] is not None else 0.0,
            "min_packet_size": int(traffic["min_packet_size"]) if traffic["min_packet_size"] is not None else 0,
            "max_packet_size": int(traffic["max_packet_size"]) if traffic["max_packet_size"] is not None else 0
        }
        for k, v in metrics["traffic_volume"].items():
            # keep formatting simple for ints
            if isinstance(v, float):
                logger.info(f"  {k}: {v:,.2f}")
            else:
                logger.info(f"  {k}: {v:,}")

        # Response time
        logger.info("\nResponse Time Analysis:")
        if "response_time_ms" in df.columns:
            resp = df.filter(F.col("response_time_ms").isNotNull()).select(
                F.avg("response_time_ms").alias("avg_response"),
                F.stddev("response_time_ms").alias("std_response"),
                F.expr("percentile_approx(response_time_ms, 0.5)").alias("p50"),
                F.expr("percentile_approx(response_time_ms, 0.95)").alias("p95"),
                F.expr("percentile_approx(response_time_ms, 0.99)").alias("p99")
            ).collect()[0]
            metrics["response_time"] = {
                "avg": py_round(float(resp["avg_response"]), 2) if resp["avg_response"] is not None else 0.0,
                "std": py_round(float(resp["std_response"]), 2) if resp["std_response"] is not None else 0.0,
                "p50": py_round(float(resp["p50"]), 2) if resp["p50"] is not None else 0.0,
                "p95": py_round(float(resp["p95"]), 2) if resp["p95"] is not None else 0.0,
                "p99": py_round(float(resp["p99"]), 2) if resp["p99"] is not None else 0.0
            }
            for k, v in metrics["response_time"].items():
                logger.info(f"  {k}: {v:.2f} ms")
        else:
            metrics["response_time"] = {}

        # Protocol distribution
        logger.info("\nProtocol Distribution:")
        total_count = df.count() or 1
        prot_rows = (
            df.groupBy("protocol")
            .agg(F.count("*").alias("count"), F.avg("packet_size").alias("avg_packet_size"))
            .orderBy(F.col("count").desc()).collect()
        )
        metrics["protocol_distribution"] = []
        for r in prot_rows:
            pct = py_round((r["count"] / total_count) * 100, 2)
            metrics["protocol_distribution"].append({
                "protocol": r["protocol"],
                "count": r["count"],
                "percentage": pct,
                "avg_packet_size": py_round(r["avg_packet_size"], 2) if r["avg_packet_size"] is not None else 0.0
            })
            logger.info(f"  {r['protocol']}: {r['count']:,} ({pct:.2f}%)")

        # Port usage
        logger.info("\nTop 10 Most Used Ports:")
        port_rows = (
            df.groupBy("dest_port", "service").count()
            .orderBy(F.col("count").desc()).limit(10).collect()
        )
        metrics["port_usage"] = [{"port": r["dest_port"], "service": r["service"], "count": r["count"]} for r in port_rows]
        for r in port_rows:
            logger.info(f"  Port {r['dest_port']} ({r['service']}): {r['count']:,}")

        # Connection patterns
        logger.info("\nConnection Patterns:")
        conn_stats = (
            df.groupBy("source_ip", "dest_ip")
            .agg(F.count("*").alias("connection_count"), F.avg("response_time_ms").alias("avg_response"))
            .agg(
                F.avg("connection_count").alias("avg_connections_per_pair"),
                F.max("connection_count").alias("max_connections_per_pair"),
                F.count("*").alias("unique_connections")
            ).collect()[0]
        )
        metrics["connections"] = {
            "avg_per_pair": py_round(float(conn_stats["avg_connections_per_pair"]), 2) if conn_stats["avg_connections_per_pair"] is not None else 0.0,
            "max_per_pair": int(conn_stats["max_connections_per_pair"]) if conn_stats["max_connections_per_pair"] is not None else 0,
            "unique_pairs": int(conn_stats["unique_connections"]) if conn_stats["unique_connections"] is not None else 0
        }
        logger.info(f"  Average connections per IP pair: {metrics['connections']['avg_per_pair']:.2f}")
        logger.info(f"  Maximum connections per IP pair: {metrics['connections']['max_per_pair']}")
        logger.info(f"  Unique connection pairs: {metrics['connections']['unique_pairs']:,}")

        return metrics

    def identify_anomalies(self, df: DataFrame):
        """Identify anomalies using statistical methods"""
        logger.info("\n" + "="*60)
        logger.info("ANOMALY DETECTION")
        logger.info("="*60)

        numeric_cols = ["packet_size", "response_time_ms", "bytes_sent", "bytes_received"]
        anomalies = []

        for col_name in numeric_cols:
            if col_name in df.columns:
                stats = df.select(F.avg(col_name).alias("mean"), F.stddev(col_name).alias("std")).collect()[0]
                if stats["mean"] is not None and stats["std"] is not None and stats["std"] > 0:
                    mean_val = float(stats["mean"])
                    std_val = float(stats["std"])
                    outliers = (
                        df.withColumn(
                            "z_score",
                            F.abs((F.col(col_name) - F.lit(mean_val)) / F.lit(std_val))
                        ).filter(F.col("z_score") > 3)
                    )
                    outlier_count = outliers.count()
                    logger.info(f"\n{col_name} outliers (z-score > 3): {outlier_count:,}")
                    if 0 < outlier_count < 100:
                        for row in (
                            outliers.select("timestamp", "source_ip", "dest_ip", F.col(col_name), "z_score")
                            .orderBy(F.col("z_score").desc()).limit(5).collect()
                        ):
                            anomalies.append({
                                "type": f"{col_name}_outlier",
                                "timestamp": str(row["timestamp"]),
                                "source_ip": row["source_ip"],
                                "dest_ip": row["dest_ip"],
                                "value": float(row[col_name]),
                                "z_score": py_round(float(row["z_score"]), 2)
                            })

        logger.info("\nSuspicious IP Behavior Detection:")
        suspicious_ips = (
            df.groupBy("source_ip").agg(
                F.count("*").alias("total_requests"),
                F.countDistinct("dest_port").alias("unique_ports"),
                F.countDistinct("dest_ip").alias("unique_targets"),
                F.avg("packet_size").alias("avg_packet_size"),
                F.stddev("packet_size").alias("std_packet_size"),
                (F.collect_set("attack_type") if "attack_type" in df.columns else F.array().cast(T.ArrayType(T.StringType()))).alias("attack_types")
            )
            .filter((F.col("unique_ports") > 50) | (F.col("total_requests") > 1000) | (F.col("unique_targets") > 20))
            .orderBy(F.col("total_requests").desc())
            .limit(20)
        )

        for row in suspicious_ips.take(10):
            logger.info(
                f"  {row['source_ip']}: {row['total_requests']:,} requests, "
                f"{row['unique_ports']} ports, {row['unique_targets']} targets"
            )
            anomalies.append({
                "type": "suspicious_ip",
                "source_ip": row["source_ip"],
                "total_requests": int(row["total_requests"]),
                "unique_ports": int(row["unique_ports"]),
                "unique_targets": int(row["unique_targets"])
            })

        return suspicious_ips, anomalies

    def generate_reports(self, df: DataFrame, quality_report: dict,
                         attack_analysis: dict, metrics: dict, anomalies: list):
        """Generate comprehensive reports"""
        logger.info("\n" + "="*60)
        logger.info("GENERATING REPORTS")
        logger.info("="*60)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        completeness_list = [v["percentage"] for v in quality_report["null_counts"].values()] or [0.0]
        completeness = py_round(100 - float(np.mean(completeness_list)), 2)

        # Executive Summary
        summary = {
            "report_timestamp": datetime.now().isoformat(),
            "data_overview": {
                "total_records": df.count(),
                "time_range": {
                    "start": str(df.select(F.min("timestamp")).collect()[0][0]),
                    "end": str(df.select(F.max("timestamp")).collect()[0][0])
                },
                "unique_source_ips": df.select("source_ip").distinct().count(),
                "unique_dest_ips": df.select("dest_ip").distinct().count()
            },
            "attack_summary": attack_analysis.get("overall", {}),
            "data_quality": {
                "completeness": completeness,
                "duplicate_percentage": quality_report["duplicates"]["percentage"]
            },
            "key_findings": {
                "top_attacker": attack_analysis["top_attackers"][0] if attack_analysis.get("top_attackers") else None,
                "most_common_attack": (
                    max(attack_analysis.get("attack_distribution", {}).items(), key=lambda x: x[1]["count"])[0]
                    if attack_analysis.get("attack_distribution") else None
                ),
                "peak_attack_hour": (
                    max(attack_analysis.get("hourly_pattern", {}).items(), key=lambda x: x[1]["attacks"])[0]
                    if attack_analysis.get("hourly_pattern") else None
                )
            }
        }

        # Save reports
        reports_dir = os.path.join(self.output_dir, f"batch_report_{timestamp}")
        os.makedirs(reports_dir, exist_ok=True)

        with open(os.path.join(reports_dir, "executive_summary.json"), "w") as f:
            json.dump(summary, f, indent=2, default=str)
        with open(os.path.join(reports_dir, "data_quality_report.json"), "w") as f:
            json.dump(quality_report, f, indent=2, default=str)
        with open(os.path.join(reports_dir, "attack_analysis.json"), "w") as f:
            json.dump(attack_analysis, f, indent=2, default=str)
        with open(os.path.join(reports_dir, "advanced_metrics.json"), "w") as f:
            json.dump(metrics, f, indent=2, default=str)
        with open(os.path.join(reports_dir, "anomalies.json"), "w") as f:
            json.dump(anomalies, f, indent=2, default=str)

        logger.info(f"\nReports saved to: {reports_dir}")

        # Visualizations
        self.create_visualizations(df, attack_analysis, metrics, reports_dir)
        return reports_dir

    def create_visualizations(self, df: DataFrame, attack_analysis: dict,
                              metrics: dict, output_dir: str):
        """Create visualization plots"""
        try:
            # keep to plain matplotlib for portability
            matplotlib.rcParams.update({"axes.grid": True})
            fig, axes = plt.subplots(2, 3, figsize=(18, 12))

            # 1. Attack Type Distribution
            if attack_analysis.get("attack_distribution"):
                attack_types = list(attack_analysis["attack_distribution"].keys())
                attack_counts = [v["count"] for v in attack_analysis["attack_distribution"].values()]
                axes[0, 0].bar(attack_types, attack_counts, alpha=0.7)
                axes[0, 0].set_title('Attack Type Distribution')
                axes[0, 0].set_xlabel('Attack Type')
                axes[0, 0].set_ylabel('Count')
                axes[0, 0].tick_params(axis='x', rotation=45)

            # 2. Hourly Attack Pattern
            if attack_analysis.get("hourly_pattern"):
                hours = sorted(attack_analysis["hourly_pattern"].keys())
                hourly_counts = [attack_analysis["hourly_pattern"][h]["attacks"] for h in hours]
                axes[0, 1].plot(hours, hourly_counts, marker='o')
                axes[0, 1].set_title('Attack Pattern by Hour')
                axes[0, 1].set_xlabel('Hour of Day')
                axes[0, 1].set_ylabel('Attack Count')

            # 3. Protocol Distribution
            if metrics.get("protocol_distribution"):
                protocols = [p["protocol"] for p in metrics["protocol_distribution"]]
                protocol_counts = [p["count"] for p in metrics["protocol_distribution"]]
                axes[0, 2].pie(protocol_counts, labels=protocols, autopct='%1.1f%%')
                axes[0, 2].set_title('Protocol Distribution')

            # 4. Top Attacking IPs
            if attack_analysis.get("top_attackers"):
                top_ips = [a["ip"][:15] + "..." if len(a["ip"]) > 15 else a["ip"]
                           for a in attack_analysis["top_attackers"][:5]]
                top_counts = [a["attacks"] for a in attack_analysis["top_attackers"][:5]]
                axes[1, 0].barh(top_ips, top_counts)
                axes[1, 0].set_title('Top 5 Attacking IPs')
                axes[1, 0].set_xlabel('Attack Count')

            # 5. Geographic Distribution
            if attack_analysis.get("geographic"):
                countries = [g["country"] for g in attack_analysis["geographic"][:5]]
                geo_counts = [g["attacks"] for g in attack_analysis["geographic"][:5]]
                axes[1, 1].bar(countries, geo_counts, alpha=0.7)
                axes[1, 1].set_title('Top 5 Attack Source Countries')
                axes[1, 1].set_xlabel('Country')
                axes[1, 1].set_ylabel('Attack Count')

            # 6. Response Time Distribution
            if metrics.get("response_time"):
                percentiles = ['p50', 'p95', 'p99']
                values = [metrics["response_time"].get(p, 0) for p in percentiles]
                axes[1, 2].bar(percentiles, values)
                axes[1, 2].set_title('Response Time Percentiles')
                axes[1, 2].set_xlabel('Percentile')
                axes[1, 2].set_ylabel('Response Time (ms)')

            plt.suptitle('DDoS Attack Analysis Dashboard', fontsize=16, fontweight='bold')
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, 'analysis_dashboard.png'), dpi=150, bbox_inches='tight')
            plt.close()
            logger.info("Visualizations saved")
        except Exception as e:
            logger.warning(f"Could not create visualizations: {e}")

    def run_batch_analysis(self, file_path: str):
        """Execute complete batch analysis pipeline"""
        logger.info("\n" + "="*70)
        logger.info("STARTING BATCH PROCESSING PIPELINE FOR DDOS ANALYSIS")
        logger.info("="*70)

        start_time = datetime.now()

        try:
            df = self.load_data(file_path)
            quality_report = self.data_quality_assessment(df)
            df_clean = self.clean_data(df)
            attack_analysis = self.analyze_attack_patterns(df_clean)
            metrics = self.calculate_advanced_metrics(df_clean)
            suspicious_ips, anomalies = self.identify_anomalies(df_clean)
            report_dir = self.generate_reports(df_clean, quality_report, attack_analysis, metrics, anomalies)

            execution_time = (datetime.now() - start_time).total_seconds()

            logger.info("\n" + "="*70)
            logger.info("BATCH PROCESSING COMPLETED SUCCESSFULLY")
            logger.info(f"Execution time: {execution_time:.2f} seconds")
            logger.info(f"Reports saved to: {report_dir}")
            logger.info("="*70)

            return {
                "status": "success",
                "execution_time": execution_time,
                "report_directory": report_dir,
                "records_processed": df_clean.count(),
                "summary": attack_analysis.get("overall", {})
            }

        except Exception as e:
            logger.error(f"Batch processing failed: {e}")
            return {"status": "failed", "error": str(e)}

        finally:
            self.spark.stop()


def main():
    parser = argparse.ArgumentParser(description='Batch DDoS Analysis')
    parser.add_argument('--input', default='data/network_traffic.csv', help='Input data file')
    parser.add_argument('--output', default='reports/', help='Output directory for reports')
    args = parser.parse_args()

    processor = BatchProcessor(output_dir=args.output)
    result = processor.run_batch_analysis(args.input)

    if result["status"] == "success":
        logger.info(f"\n✅ Analysis complete! Check {result['report_directory']} for results.")
    else:
        logger.error(f"\n❌ Analysis failed: {result.get('error')}")


if __name__ == "__main__":
    main()
