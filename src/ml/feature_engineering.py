import os
import re
import yaml 
import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder, RobustScaler
from sklearn.feature_selection import SelectKBest, f_classif, mutual_info_classif
from scipy import stats
from typing import List, Dict, Tuple, Optional
import logging
import json

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FeatureEngineer:
    """Feature engineering for DDoS detection"""
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize feature engineer"""
        
        self.scaler = StandardScaler()
        self.robust_scaler = RobustScaler()
        self.label_encoders = {}
        self.feature_names = []
        self.feature_importance = {}
        
        # Load configuration if provided
        self.config = self._load_config(config_path)
        logger.info("Feature Engineer initialized")
    
    def _get_default_config(self) -> Dict:
        """Get default feature engineering configuration"""
        return {
            "time_windows": [60, 300, 600],  # 1min, 5min, 10min
            "aggregations": ["count", "mean", "std", "min", "max"],
            "categorical_features": ["protocol", "service", "country", "flags"],
            "numeric_features": ["packet_size", "response_time_ms", "bytes_sent", "bytes_received", "ttl"],
            "target_column": "is_attack",
            "feature_selection": {
                "method": "mutual_info",
                "top_k": 50
            }
        }
    
    def _deep_merge(self, base: dict, override: dict) -> dict:
        """Deep-merge dicts: values in override take precedence."""
        out = dict(base)
        for k, v in (override or {}).items():
            if k in out and isinstance(out[k], dict) and isinstance(v, dict):
                out[k] = self._deep_merge(out[k], v)
            else:
                out[k] = v
        return out

    def _load_config(self, config_path: Optional[str]) -> dict:
        defaults = self._get_default_config()
        if not config_path or not os.path.exists(config_path):
            return defaults

        _, ext = os.path.splitext(config_path.lower())
        try:
            with open(config_path, "r") as f:
                if ext in (".yml", ".yaml"):
                    loaded = yaml.safe_load(f) or {}
                elif ext == ".json":
                    loaded = json.load(f)
                else:
                    try:
                        loaded = yaml.safe_load(f) or {}
                    except Exception:
                        f.seek(0)
                        loaded = json.load(f)
        except Exception as e:
            logger.warning(f"Failed to parse config ({config_path}): {e}; using defaults.")
            return defaults

        return self._deep_merge(defaults, loaded)

    def create_basic_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Create basic features from raw data"""
        logger.info("Creating basic features...")
        
        df = df.copy()
        
        # Time-based features
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df['hour'] = df['timestamp'].dt.hour
            df['minute'] = df['timestamp'].dt.minute
            df['day_of_week'] = df['timestamp'].dt.dayofweek
            df['is_weekend'] = df['day_of_week'].isin([5, 6]).astype(int)
            df['hour_sin'] = np.sin(2 * np.pi * df['hour'] / 24)
            df['hour_cos'] = np.cos(2 * np.pi * df['hour'] / 24)
            df['day_sin'] = np.sin(2 * np.pi * df['day_of_week'] / 7)
            df['day_cos'] = np.cos(2 * np.pi * df['day_of_week'] / 7)
        
        # Network-based features
        if 'source_ip' in df.columns and 'dest_ip' in df.columns:
            df['is_internal_src'] = df['source_ip'].str.startswith(('192.168', '10.', '172.'), na=False).astype(int)
            df['is_internal_dst'] = df['dest_ip'].str.startswith(('192.168', '10.', '172.'), na=False).astype(int)
            df['is_internal_traffic'] = (df['is_internal_src'] & df['is_internal_dst']).astype(int)
            df['is_external_traffic'] = ((~df['is_internal_src']) & (~df['is_internal_dst'])).astype(int)
        
        # Port-based features
        if 'dest_port' in df.columns:
            df['is_well_known_port'] = (df['dest_port'] < 1024).astype(int)
            df['is_registered_port'] = ((df['dest_port'] >= 1024) & (df['dest_port'] < 49152)).astype(int)
            df['is_dynamic_port'] = (df['dest_port'] >= 49152).astype(int)
            
            # Common service ports
            common_ports = [21, 22, 23, 25, 53, 80, 110, 443, 445, 3306, 3389, 5432, 8080, 8443]
            df['is_common_port'] = df['dest_port'].isin(common_ports).astype(int)
        
        # Protocol features
        if 'protocol' in df.columns:
            df['is_tcp'] = (df['protocol'] == 'TCP').astype(int)
            df['is_udp'] = (df['protocol'] == 'UDP').astype(int)
            df['is_icmp'] = (df['protocol'] == 'ICMP').astype(int)
        
        # Flag-based features (for TCP)
        if 'flags' in df.columns:
            df['has_syn'] = df['flags'].str.contains('SYN', na=False).astype(int)
            df['has_ack'] = df['flags'].str.contains('ACK', na=False).astype(int)
            df['has_fin'] = df['flags'].str.contains('FIN', na=False).astype(int)
            df['has_psh'] = df['flags'].str.contains('PSH', na=False).astype(int)
            df['has_rst'] = df['flags'].str.contains('RST', na=False).astype(int)
            df['has_urg'] = df['flags'].str.contains('URG', na=False).astype(int)
            df['flag_count'] = df[['has_syn', 'has_ack', 'has_fin', 'has_psh', 'has_rst', 'has_urg']].sum(axis=1)
        
        # Response characteristics
        if 'response_time_ms' in df.columns:
            df['has_response'] = df['response_time_ms'].notna().astype(int)
            df['response_time_log'] = np.log1p(df['response_time_ms'].fillna(0))
        
        # Ratio features
        if 'bytes_sent' in df.columns and 'bytes_received' in df.columns:
            df['bytes_ratio'] = df['bytes_received'] / (df['bytes_sent'] + 1)
            df['bytes_total'] = df['bytes_sent'] + df['bytes_received']
            df['bytes_diff'] = df['bytes_received'] - df['bytes_sent']
        
        if 'packets_sent' in df.columns and 'packets_received' in df.columns:
            df['packets_ratio'] = df['packets_received'] / (df['packets_sent'] + 1)
            df['packets_total'] = df['packets_sent'] + df['packets_received']
        
        # Packet size features
        if 'packet_size' in df.columns:
            df['packet_size_log'] = np.log1p(df['packet_size'])
            df['is_small_packet'] = (df['packet_size'] < 100).astype(int)
            df['is_large_packet'] = (df['packet_size'] > 1000).astype(int)
        
        logger.info(f"Created {len(df.columns)} basic features")
        
        return df
    
    def create_aggregated_features(self, df: pd.DataFrame, group_cols: List[str] = ['source_ip']) -> pd.DataFrame:
        """Create aggregated features based on grouping"""
        logger.info(f"Creating aggregated features grouped by {group_cols}...")
        
        agg_features = []
        
        for group_col in group_cols:
            if group_col not in df.columns:
                continue
            
            # Define aggregations
            agg_dict = {
                'dest_port': ['count', 'nunique'],
                'dest_ip': ['nunique'],
                'packet_size': ['mean', 'std', 'min', 'max'],
                'response_time_ms': ['mean', 'std', 'max'],
                'bytes_sent': ['sum', 'mean', 'max'],
                'bytes_received': ['sum', 'mean', 'max'],
                #'protocol': lambda x: (x == 'TCP').mean() if 'protocol' in df.columns else 0
            }
            
            if 'is_tcp' in df.columns:
                agg_dict['is_tcp'] = ['mean'] 
            
            # Filter to available columns
            agg_dict = {k: v for k, v in agg_dict.items() if k in df.columns}
            
            # Perform aggregation
            agg_df = df.groupby(group_col).agg(agg_dict)
            
            # Flatten column names
            agg_df.columns = [f"{group_col}_{col[0]}_{col[1]}" if col[1] else f"{group_col}_{col[0]}" 
                             for col in agg_df.columns]
            
            # Reset index
            agg_df = agg_df.reset_index()
            
            # Merge back to original dataframe
            df = df.merge(agg_df, on=group_col, how='left')
        
        logger.info(f"Created {len(df.columns)} features after aggregation")
        #df.columns = [re.sub(r'[\[\]<> ]+', '_', str(c)) for c in df.columns]
        return df
    
    def create_time_window_features(self, df: pd.DataFrame, 
                                   windows: Optional[List[int]] = None) -> pd.DataFrame:
        """Create time-windowed features"""
        logger.info("Creating time window features...")
        
        if windows is None:
            windows = self.config['time_windows']
        
        if 'timestamp' not in df.columns or 'source_ip' not in df.columns:
            logger.warning("Required columns for time window features not found")
            return df
        
        df = df.sort_values('timestamp')
        
        for window in windows:
            logger.info(f"  Creating features for {window} second window...")
            
            # Create time-based grouping
            df[f'time_window_{window}'] = df['timestamp'].dt.floor(f'{window}S')
            
            # Calculate features per time window
            window_features = df.groupby(['source_ip', f'time_window_{window}']).agg({
                'dest_port': 'count',  # Request rate
                'dest_ip': 'nunique',  # Unique targets
                'packet_size': ['mean', 'std'],
                'response_time_ms': 'mean'
            }).reset_index()
            
            # Flatten column names
            window_features.columns = [f'{col[0]}_{col[1]}_{window}' if col[1] 
                                      else col[0] for col in window_features.columns]
            
            # Rename columns
            rename_dict = {
                f'dest_port_count_{window}': f'requests_in_{window}s',
                f'dest_ip_nunique_{window}': f'unique_targets_in_{window}s',
                f'packet_size_mean_{window}': f'avg_packet_size_{window}s',
                f'packet_size_std_{window}': f'std_packet_size_{window}s',
                f'response_time_ms_mean_{window}': f'avg_response_{window}s'
            }
            window_features.rename(columns=rename_dict, inplace=True)
            
            # Merge back
            df = df.merge(window_features, 
                         on=['source_ip', f'time_window_{window}'], 
                         how='left')
            
            # Drop the temporary window column
            df.drop(f'time_window_{window}', axis=1, inplace=True)
        
        return df
    
    def create_statistical_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Create statistical features"""
        logger.info("Creating statistical features...")
        
        numeric_cols = self.config['numeric_features']
        
        for col in numeric_cols:
            if col not in df.columns:
                continue
            
            # Z-score
            mean_val = df[col].mean()
            std_val = df[col].std()
            if std_val > 0:
                df[f'{col}_zscore'] = (df[col] - mean_val) / std_val
            
            # Percentile rank
            df[f'{col}_percentile'] = df[col].rank(pct=True)
            
            # Distance from median
            median_val = df[col].median()
            df[f'{col}_dist_from_median'] = abs(df[col] - median_val)
        
        # Entropy calculations
        if 'source_ip' in df.columns:
            ip_counts = df['source_ip'].value_counts()
            ip_probs = ip_counts / len(df)
            ip_entropy = -np.sum(ip_probs * np.log2(ip_probs + 1e-10))
            df['ip_entropy'] = ip_entropy
        
        return df
    
    def encode_categorical_features(self, df: pd.DataFrame, 
                                   categorical_cols: Optional[List[str]] = None) -> pd.DataFrame:
        """Encode categorical features"""
        logger.info("Encoding categorical features...")
        
        if categorical_cols is None:
            categorical_cols = self.config['categorical_features']
        
        for col in categorical_cols:
            if col not in df.columns:
                continue
            
            # Skip if already numeric
            if df[col].dtype in ['int64', 'float64']:
                continue
            
            # Fill missing values
            df[col] = df[col].fillna('UNKNOWN')
            
            # Label encoding
            if col not in self.label_encoders:
                self.label_encoders[col] = LabelEncoder()
                df[f'{col}_encoded'] = self.label_encoders[col].fit_transform(df[col])
            else:
                # Handle unseen labels
                df[f'{col}_encoded'] = df[col].map(
                    lambda x: self.label_encoders[col].transform([x])[0] 
                    if x in self.label_encoders[col].classes_ else -1
                )
            
            # Frequency encoding
            freq_map = df[col].value_counts().to_dict()
            df[f'{col}_freq'] = df[col].map(freq_map)
            
            # Target encoding (if target column exists)
            if self.config['target_column'] in df.columns:
                target_mean = df.groupby(col)[self.config['target_column']].mean()
                df[f'{col}_target_encoded'] = df[col].map(target_mean)
        
        return df
    
    def select_features(self, X: pd.DataFrame, y: Optional[pd.Series] = None, 
                       method: str = 'mutual_info', top_k: int = 50) -> pd.DataFrame:
        """Select top features"""
        logger.info(f"Selecting top {top_k} features using {method}...")
        
        if y is None:
            logger.warning("No target provided for feature selection")
            return X
        
        # Remove non-numeric columns
        numeric_cols = X.select_dtypes(include=[np.number]).columns
        X_numeric = X[numeric_cols]
        
        # Handle infinite values
        X_numeric = X_numeric.replace([np.inf, -np.inf], np.nan)
        X_numeric = X_numeric.fillna(0)
        
        if method == 'mutual_info':
            selector = SelectKBest(score_func=mutual_info_classif, k=min(top_k, len(numeric_cols)))
        elif method == 'f_classif':
            selector = SelectKBest(score_func=f_classif, k=min(top_k, len(numeric_cols)))
        else:
            logger.warning(f"Unknown selection method: {method}")
            return X
        
        # Fit selector
        X_selected = selector.fit_transform(X_numeric, y)
        
        # Get selected feature names
        selected_features = X_numeric.columns[selector.get_support()].tolist()
        self.feature_names = selected_features
        
        # Store feature importance
        scores = selector.scores_
        self.feature_importance = dict(zip(X_numeric.columns, scores))
        
        logger.info(f"Selected {len(selected_features)} features")
        
        return pd.DataFrame(X_selected, columns=selected_features, index=X.index)
    
    def scale_features(self, X: pd.DataFrame, method: str = 'standard') -> pd.DataFrame:
        """Scale features"""
        logger.info(f"Scaling features using {method} scaler...")
        
        # Select numeric columns
        numeric_cols = X.select_dtypes(include=[np.number]).columns
        X_numeric = X[numeric_cols].copy()
        
        # Handle infinite values
        X_numeric = X_numeric.replace([np.inf, -np.inf], np.nan)
        X_numeric = X_numeric.fillna(0)
        
        if method == 'standard':
            X_scaled = self.scaler.fit_transform(X_numeric)
        elif method == 'robust':
            X_scaled = self.robust_scaler.fit_transform(X_numeric)
        else:
            logger.warning(f"Unknown scaling method: {method}")
            return X
        
        # Create DataFrame with scaled features
        X_scaled_df = pd.DataFrame(X_scaled, columns=numeric_cols, index=X.index)
        
        # Add back non-numeric columns
        non_numeric_cols = X.select_dtypes(exclude=[np.number]).columns
        for col in non_numeric_cols:
            X_scaled_df[col] = X[col]
        
        return X_scaled_df
    
    def engineer_features(self, df: pd.DataFrame, 
                         include_aggregations: bool = True,
                         include_time_windows: bool = True) -> pd.DataFrame:
        """Complete feature engineering pipeline"""
        logger.info("Starting feature engineering pipeline...")
        
        initial_features = len(df.columns)
        
        # Create basic features
        df = self.create_basic_features(df)
        
        # Create aggregated features
        if include_aggregations and 'source_ip' in df.columns:
            df = self.create_aggregated_features(df)
        
        # Create time window features
        if include_time_windows and 'timestamp' in df.columns:
            df = self.create_time_window_features(df)
        
        # Create statistical features
        df = self.create_statistical_features(df)
        
        # Encode categorical features
        df = self.encode_categorical_features(df)
        
        final_features = len(df.columns)
        logger.info(f"Feature engineering complete: {initial_features} -> {final_features} features")
        df.columns = [re.sub(r'[\[\]<> ]+', '_', str(c)) for c in df.columns]
        return df
    
    def get_feature_importance_report(self) -> Dict:
        """Get feature importance report"""
        if not self.feature_importance:
            return {}
        
        # Sort by importance
        sorted_importance = sorted(self.feature_importance.items(), 
                                 key=lambda x: x[1], reverse=True)
        
        report = {
            'top_features': sorted_importance[:20],
            'total_features': len(sorted_importance),
            'selected_features': self.feature_names,
            'feature_scores': self.feature_importance
        }
        
        return report


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Feature Engineering for DDoS Detection')
    parser.add_argument('--input', required=True, help='Input CSV file')
    parser.add_argument('--output', required=True, help='Output CSV file')
    parser.add_argument('--config', help='Configuration file')
    
    args = parser.parse_args()
    
    # Load data
    df = pd.read_csv(args.input)
    logger.info(f"Loaded {len(df)} records")
    
    # Initialize feature engineer
    fe = FeatureEngineer(config_path=args.config)
    
    # Engineer features
    df_engineered = fe.engineer_features(df)
    
    # Save engineered features
    df_engineered.to_csv(args.output, index=False)
    logger.info(f"Saved engineered features to {args.output}")
    
    # Get feature importance
    if 'is_attack' in df.columns:
        X = df_engineered.select_dtypes(include=[np.number])
        y = df['is_attack']
        X_selected = fe.select_features(X, y)
        
        report = fe.get_feature_importance_report()
        logger.info(f"Top 5 features: {report['top_features'][:5]}")


if __name__ == "__main__":
    main()