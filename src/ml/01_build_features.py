#!/usr/bin/env python3
"""
Build ML-ready feature datasets and persist them as artifacts (Parquet or CSV).

Usage examples:
  # From repo root
  python src/ml/01_build_features.py --input-csv network_traffic.csv --out-dir data/ml

  # Or read from Postgres (requires SQLAlchemy/psycopg2)
  python src/ml/01_build_features.py \
      --pg-host localhost --pg-port 5432 --pg-db ddos --pg-user ddos_app --pg-password secret \
      --pg-table ddos.network_events --out-dir data/ml --format parquet --time-split

Notes:
- By default we do a chronological split by timestamp (train/val/test = 60/20/20).
- If no timestamp or --time-split False, we fall back to stratified random split.
- Output files: features_train.parquet|csv, features_val.*, features_test.*, and features_meta.json.
"""

import os
import sys
import json
import argparse
import logging
from typing import Tuple, Optional

import pandas as pd
import numpy as np

# Optional: for random split fallback
from sklearn.model_selection import train_test_split

# Local import
# Ensure repo root is on sys.path so `src` package can be imported
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from src.ml.feature_engineering import FeatureEngineer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("build_features")


def try_read_parquet_support() -> bool:
    try:
        import pyarrow  # noqa: F401
        return True
    except Exception:
        try:
            import fastparquet  # noqa: F401
            return True
        except Exception:
            return False


def read_input(
    input_csv: Optional[str],
    pg_host: Optional[str],
    pg_port: Optional[int],
    pg_db: Optional[str],
    pg_user: Optional[str],
    pg_password: Optional[str],
    pg_table: Optional[str],
) -> pd.DataFrame:
    if input_csv and os.path.exists(input_csv):
        logger.info(f"Reading CSV: {input_csv}")
        df = pd.read_csv(input_csv)
        return df

    # Try Postgres
    if all([pg_host, pg_port, pg_db, pg_user, pg_table]):
        logger.info(f"Reading Postgres table: {pg_table} on {pg_host}:{pg_port}/{pg_db}")
        try:
            from sqlalchemy import create_engine
            password = pg_password or ""
            engine = create_engine(f"postgresql+psycopg2://{pg_user}:{password}@{pg_host}:{pg_port}/{pg_db}")
            df = pd.read_sql(f"SELECT * FROM {pg_table}", con=engine)
            return df
        except Exception as e:
            logger.error(f"Failed to read from Postgres: {e}")
            raise

    raise FileNotFoundError("No valid input source provided. Use --input-csv or Postgres connection args.")


def ensure_label(df: pd.DataFrame) -> pd.DataFrame:
    """
    Ensure we have a binary label column 'label' (0 normal, 1 attack).
    Prefer existing 'is_attack' if present; else derive from attack_type if possible.
    """
    df = df.copy()
    if "is_attack" in df.columns:
        df["label"] = df["is_attack"].astype(int)
    elif "attack_type" in df.columns:
        df["label"] = (~df["attack_type"].fillna("").isin(["", "none", "normal"])).astype(int)
    else:
        # If no explicit label, default all to normal (0); user can relabel later
        logger.warning("No 'is_attack' or 'attack_type' column found; defaulting label=0 for all rows.")
        df["label"] = 0
    return df


def parse_timestamp(df: pd.DataFrame, ts_col: str) -> pd.DataFrame:
    df = df.copy()
    if ts_col in df.columns:
        try:
            df[ts_col] = pd.to_datetime(df[ts_col], errors="coerce", utc=True)
        except Exception:
            df[ts_col] = pd.to_datetime(df[ts_col], errors="coerce")
    else:
        logger.warning(f"Timestamp column '{ts_col}' not found; time-based split may be disabled.")
    return df


def chronological_split(
    df: pd.DataFrame, ts_col: str, splits=(0.6, 0.2, 0.2), stratify_col: Optional[str] = None
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    assert abs(sum(splits) - 1.0) < 1e-6, "Splits must sum to 1.0"
    df = df.sort_values(ts_col) if ts_col in df.columns else df.copy()
    n = len(df)
    n_train = int(n * splits[0])
    n_val = int(n * splits[1])
    train_df = df.iloc[:n_train]
    val_df = df.iloc[n_train:n_train + n_val]
    test_df = df.iloc[n_train + n_val:]
    return train_df, val_df, test_df


def stratified_random_split(
    df: pd.DataFrame, label_col: str, splits=(0.6, 0.2, 0.2), random_state=42
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    assert abs(sum(splits) - 1.0) < 1e-6, "Splits must sum to 1.0"
    test_size = splits[2]
    val_size = splits[1] / (1.0 - test_size)

    X = df.drop(columns=[label_col])
    y = df[label_col]

    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y if y.nunique() > 1 else None
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=val_size, random_state=random_state, stratify=y_temp if y.nunique() > 1 else None
    )

    train_df = X_train.copy()
    train_df[label_col] = y_train.values
    val_df = X_val.copy()
    val_df[label_col] = y_val.values
    test_df = X_test.copy()
    test_df[label_col] = y_test.values
    return train_df, val_df, test_df


def persist(df: pd.DataFrame, out_path: str, fmt: str):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    if fmt == "parquet":
        if try_read_parquet_support():
            df.to_parquet(out_path, index=False)
            return
        else:
            logger.warning("Parquet engine not available (pyarrow/fastparquet). Falling back to CSV.")
            fmt = "csv"
    if fmt == "csv":
        df.to_csv(out_path, index=False)
    else:
        raise ValueError(f"Unsupported format: {fmt}")


def main():
    parser = argparse.ArgumentParser(description="Build and persist ML-ready feature datasets.")
    parser.add_argument("--input-csv", type=str, default="network_traffic.csv",
                        help="Path to input CSV (default: network_traffic.csv)")
    parser.add_argument("--pg-host", type=str, default=None)
    parser.add_argument("--pg-port", type=int, default=5432)
    parser.add_argument("--pg-db", type=str, default=None)
    parser.add_argument("--pg-user", type=str, default=None)
    parser.add_argument("--pg-password", type=str, default=None)
    parser.add_argument("--pg-table", type=str, default=None,
                        help="Schema-qualified table name, e.g., ddos.network_events")
    parser.add_argument("--out-dir", type=str, default="data/ml",
                        help="Output directory for feature artifacts")
    parser.add_argument("--format", type=str, default="parquet", choices=["parquet", "csv"],
                        help="Output format (default: parquet, falls back to CSV if engine missing)")
    parser.add_argument("--timestamp-col", type=str, default="timestamp")
    parser.add_argument("--label-col", type=str, default="label")
    parser.add_argument("--time-split", action="store_true", help="Use chronological split if timestamp present")
    parser.add_argument("--train", type=float, default=0.6)
    parser.add_argument("--val", type=float, default=0.2)
    parser.add_argument("--test", type=float, default=0.2)
    parser.add_argument("--config", type=str, default=None, help="Optional YAML/JSON to override feature config")
    args = parser.parse_args()

    splits = (args.train, args.val, args.test)
    if abs(sum(splits) - 1.0) > 1e-6:
        parser.error("--train + --val + --test must sum to 1.0")

    # 1) Read input
    df_raw = read_input(
        input_csv=args.input_csv,
        pg_host=args.pg_host, pg_port=args.pg_port, pg_db=args.pg_db,
        pg_user=args.pg_user, pg_password=args.pg_password, pg_table=args.pg_table
    )
    logger.info(f"Loaded raw shape: {df_raw.shape}")

    # 2) Ensure timestamp and label
    df_raw = parse_timestamp(df_raw, args.timestamp_col)
    df_raw = ensure_label(df_raw)

    # 3) Feature engineering
    fe = FeatureEngineer(config_path=args.config)
    df_feat = fe.engineer_features(df_raw, include_aggregations=True, include_time_windows=True)
    # Keep original timestamp & attack_type if present for auditing
    for col in [args.timestamp_col, "attack_type", "source_ip", "dest_ip", "dest_port"]:
        if col in df_raw.columns and col not in df_feat.columns:
            df_feat[col] = df_raw[col]
    # Ensure label present
    if args.label_col not in df_feat.columns and "label" in df_raw.columns:
        df_feat[args.label_col] = df_raw["label"].values

    # Drop rows with NA label
    df_feat = df_feat.dropna(subset=[args.label_col])
    # Move label to last column for readability
    cols = [c for c in df_feat.columns if c != args.label_col] + [args.label_col]
    df_feat = df_feat[cols]

    logger.info(f"Engineered feature shape: {df_feat.shape} (columns: {len(df_feat.columns)})")

    # 4) Split
    if args.time_split and args.timestamp_col in df_feat.columns and pd.api.types.is_datetime64_any_dtype(df_feat[args.timestamp_col]):
        logger.info("Using chronological split by timestamp")
        train_df, val_df, test_df = chronological_split(df_feat, args.timestamp_col, splits=splits)
    else:
        logger.info("Using stratified random split")
        train_df, val_df, test_df = stratified_random_split(df_feat, label_col=args.label_col, splits=splits)

    # 5) Persist
    os.makedirs(args.out_dir, exist_ok=True)
    train_path = os.path.join(args.out_dir, f"features_train.{args.format}")
    val_path   = os.path.join(args.out_dir, f"features_val.{args.format}")
    test_path  = os.path.join(args.out_dir, f"features_test.{args.format}")

    persist(train_df, train_path, args.format)
    persist(val_df,   val_path,   args.format)
    persist(test_df,  test_path,  args.format)

    # 6) Save a small metadata JSON
    meta = {
        "input_source": args.input_csv if args.input_csv else f"postgres://{args.pg_host}:{args.pg_port}/{args.pg_db}:{args.pg_table}",
        "timestamp_col": args.timestamp_col,
        "label_col": args.label_col,
        "splits": {"train": args.train, "val": args.val, "test": args.test},
        "format": args.format,
        "rows": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
        "n_features": train_df.shape[1],
        "feature_columns": [c for c in train_df.columns if c not in [args.label_col]],
    }
    with open(os.path.join(args.out_dir, "features_meta.json"), "w") as f:
        json.dump(meta, f, indent=2)

    logger.info(f"Wrote:\n  {train_path}\n  {val_path}\n  {test_path}\n  {os.path.join(args.out_dir, 'features_meta.json')}")
    logger.info("Done.")

if __name__ == "__main__":
    main()
