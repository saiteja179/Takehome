#!/usr/bin/env python3
"""
Data Quality Utilities for DDoS Detection Pipeline
"""

import pandas as pd
import numpy as np
from typing import Dict, List, Optional, Tuple, Any
import logging
import re
from datetime import datetime

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class DataQualityChecker:
    """Check and improve data quality"""
    
    def __init__(self, config: Optional[Dict] = None):
        """Initialize data quality checker"""
        self.config = config or self._get_default_config()
        self.quality_report = {}
        
    def _get_default_config(self) -> Dict:
        """Get default configuration"""
        return {
            'null_threshold': 0.5,  # Max allowed null percentage
            'duplicate_threshold': 0.1,  # Max allowed duplicate percentage
            'outlier_threshold': 3,  # Z-score threshold for outliers
            'ip_validation': True,
            'timestamp_validation': True,
            'value_ranges': {
                'packet_size': (20, 65535),
                'response_time_ms': (0, 100000),
                'ttl': (1, 255),
                'source_port': (1, 65535),
                'dest_port': (1, 65535)
            }
        }
    
    def check_data_quality(self, df: pd.DataFrame) -> Dict:
        """Comprehensive data quality check"""
        logger.info("Performing data quality assessment...")
        
        report = {
            'total_records': len(df),
            'total_columns': len(df.columns),
            'issues': [],
            'warnings': [],
            'metrics': {}
        }
        
        # Check for nulls
        null_report = self._check_nulls(df)
        report['null_analysis'] = null_report
        
        # Check for duplicates
        dup_report = self._check_duplicates(df)
        report['duplicate_analysis'] = dup_report
        
        # Check data types
        type_report = self._check_data_types(df)
        report['type_analysis'] = type_report
        
        # Validate IPs
        if self.config['ip_validation']:
            ip_report = self._validate_ips(df)
            report['ip_validation'] = ip_report
        
        # Validate timestamps
        if self.config['timestamp_validation']:
            ts_report = self._validate_timestamps(df)
            report['timestamp_validation'] = ts_report
        
        # Check value ranges
        range_report = self._check_value_ranges(df)
        report['range_validation'] = range_report
        
        # Check for outliers
        outlier_report = self._check_outliers(df)
        report['outlier_analysis'] = outlier_report
        
        # Calculate quality score
        report['quality_score'] = self._calculate_quality_score(report)
        
        self.quality_report = report
        return report
    
    def _check_nulls(self, df: pd.DataFrame) -> Dict:
        """Check for null values"""
        null_counts = df.isnull().sum()
        null_percentages = (null_counts / len(df)) * 100
        
        critical_nulls = []
        for col, pct in null_percentages.items():
            if pct > self.config['null_threshold'] * 100:
                critical_nulls.append({
                    'column': col,
                    'null_count': int(null_counts[col]),
                    'null_percentage': float(pct)
                })
        
        return {
            'total_nulls': int(null_counts.sum()),
            'columns_with_nulls': null_counts[null_counts > 0].to_dict(),
            'critical_nulls': critical_nulls
        }
    
    def _check_duplicates(self, df: pd.DataFrame) -> Dict:
        """Check for duplicate records"""
        duplicates = df.duplicated()
        dup_count = duplicates.sum()
        dup_percentage = (dup_count / len(df)) * 100
        
        # Find duplicate patterns
        if dup_count > 0:
            dup_df = df[duplicates]
            dup_patterns = {
                'by_source_ip': dup_df['source_ip'].value_counts().head(5).to_dict() if 'source_ip' in df.columns else {},
                'by_timestamp': dup_df['timestamp'].value_counts().head(5).to_dict() if 'timestamp' in df.columns else {}
            }
        else:
            dup_patterns = {}
        
        return {
            'duplicate_count': int(dup_count),
            'duplicate_percentage': float(dup_percentage),
            'is_critical': dup_percentage > self.config['duplicate_threshold'] * 100,
            'patterns': dup_patterns
        }
    
    def _check_data_types(self, df: pd.DataFrame) -> Dict:
        """Check data types"""
        type_info = {}
        issues = []
        
        expected_types = {
            'source_port': 'numeric',
            'dest_port': 'numeric',
            'packet_size': 'numeric',
            'ttl': 'numeric',
            'response_time_ms': 'numeric',
            'timestamp': 'datetime',
            'source_ip': 'string',
            'dest_ip': 'string'
        }
        
        for col in df.columns:
            dtype = str(df[col].dtype)
            type_info[col] = dtype
            
            if col in expected_types:
                expected = expected_types[col]
                if expected == 'numeric' and not pd.api.types.is_numeric_dtype(df[col]):
                    issues.append(f"Column {col} should be numeric but is {dtype}")
                elif expected == 'datetime' and not pd.api.types.is_datetime64_any_dtype(df[col]):
                    issues.append(f"Column {col} should be datetime but is {dtype}")
        
        return {
            'data_types': type_info,
            'issues': issues
        }
    
    def _validate_ips(self, df: pd.DataFrame) -> Dict:
        """Validate IP addresses"""
        ip_pattern = re.compile(
            r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
            r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        )
        
        results = {}
        
        for col in ['source_ip', 'dest_ip']:
            if col in df.columns:
                valid_mask = df[col].astype(str).apply(lambda x: bool(ip_pattern.match(x)))
                invalid_count = (~valid_mask).sum()
                
                results[col] = {
                    'invalid_count': int(invalid_count),
                    'invalid_percentage': float((invalid_count / len(df)) * 100),
                    'sample_invalid': df[~valid_mask][col].head(5).tolist() if invalid_count > 0 else []
                }
        
        return results
    
    def _validate_timestamps(self, df: pd.DataFrame) -> Dict:
        """Validate timestamps"""
        if 'timestamp' not in df.columns:
            return {'status': 'no_timestamp_column'}
        
        # Try to parse timestamps
        parsed = pd.to_datetime(df['timestamp'], errors='coerce')
        invalid_count = parsed.isna().sum()
        
        # Check for future dates
        current_time = datetime.now()
        future_dates = (parsed > current_time).sum()
        
        # Check for very old dates
        min_date = datetime(2020, 1, 1)
        old_dates = (parsed < min_date).sum()
        
        return {
            'invalid_count': int(invalid_count),
            'invalid_percentage': float((invalid_count / len(df)) * 100),
            'future_dates': int(future_dates),
            'old_dates': int(old_dates),
            'date_range': {
                'min': str(parsed.min()),
                'max': str(parsed.max())
            }
        }
    
    def _check_value_ranges(self, df: pd.DataFrame) -> Dict:
        """Check if values are within expected ranges"""
        issues = []
        
        for col, (min_val, max_val) in self.config['value_ranges'].items():
            if col in df.columns and pd.api.types.is_numeric_dtype(df[col]):
                out_of_range = df[(df[col] < min_val) | (df[col] > max_val)]
                if len(out_of_range) > 0:
                    issues.append({
                        'column': col,
                        'expected_range': (min_val, max_val),
                        'out_of_range_count': len(out_of_range),
                        'out_of_range_percentage': float((len(out_of_range) / len(df)) * 100)
                    })
        
        return {
            'issues': issues,
            'total_issues': len(issues)
        }
    
    def _check_outliers(self, df: pd.DataFrame) -> Dict:
        """Check for outliers using z-score"""
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        outliers = {}
        
        for col in numeric_cols:
            if col in df.columns:
                mean = df[col].mean()
                std = df[col].std()
                
                if std > 0:
                    z_scores = np.abs((df[col] - mean) / std)
                    outlier_mask = z_scores > self.config['outlier_threshold']
                    outlier_count = outlier_mask.sum()
                    
                    if outlier_count > 0:
                        outliers[col] = {
                            'count': int(outlier_count),
                            'percentage': float((outlier_count / len(df)) * 100),
                            'mean': float(mean),
                            'std': float(std),
                            'sample_values': df[outlier_mask][col].head(5).tolist()
                        }
        
        return outliers
    
    def _calculate_quality_score(self, report: Dict) -> float:
        """Calculate overall data quality score"""
        score = 100.0
        
        # Deduct for nulls
        if 'null_analysis' in report:
            null_pct = (report['null_analysis']['total_nulls'] / 
                       (report['total_records'] * report['total_columns'])) * 100
            score -= min(null_pct * 2, 20)  # Max 20 point deduction
        
        # Deduct for duplicates
        if 'duplicate_analysis' in report:
            dup_pct = report['duplicate_analysis']['duplicate_percentage']
            score -= min(dup_pct * 3, 15)  # Max 15 point deduction
        
        # Deduct for invalid IPs
        if 'ip_validation' in report:
            for col, info in report['ip_validation'].items():
                score -= min(info['invalid_percentage'], 10)  # Max 10 points per IP column
        
        # Deduct for timestamp issues
        if 'timestamp_validation' in report and 'invalid_percentage' in report['timestamp_validation']:
            score -= min(report['timestamp_validation']['invalid_percentage'], 10)
        
        # Deduct for value range issues
        if 'range_validation' in report:
            score -= min(len(report['range_validation']['issues']) * 2, 10)
        
        # Deduct for outliers
        if 'outlier_analysis' in report:
            score -= min(len(report['outlier_analysis']) * 1, 10)
        
        return max(score, 0.0)
    
    def clean_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """Clean data based on quality checks"""
        logger.info("Cleaning data...")
        
        df_clean = df.copy()
        
        # Remove duplicates
        df_clean = df_clean.drop_duplicates()
        
        # Handle nulls
        for col in df_clean.columns:
            if df_clean[col].dtype in ['float64', 'int64']:
                df_clean[col].fillna(df_clean[col].median(), inplace=True)
            else:
                df_clean[col].fillna('UNKNOWN', inplace=True)
        
        # Fix invalid IPs
        ip_pattern = re.compile(
            r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
            r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        )
        
        for col in ['source_ip', 'dest_ip']:
            if col in df_clean.columns:
                valid_mask = df_clean[col].astype(str).apply(lambda x: bool(ip_pattern.match(x)))
                df_clean = df_clean[valid_mask]
        
        # Fix timestamps
        if 'timestamp' in df_clean.columns:
            df_clean['timestamp'] = pd.to_datetime(df_clean['timestamp'], errors='coerce')
            df_clean = df_clean.dropna(subset=['timestamp'])
        
        # Clip values to valid ranges
        for col, (min_val, max_val) in self.config['value_ranges'].items():
            if col in df_clean.columns and pd.api.types.is_numeric_dtype(df_clean[col]):
                df_clean[col] = df_clean[col].clip(lower=min_val, upper=max_val)
        
        logger.info(f"Data cleaned. Rows: {len(df)} -> {len(df_clean)}")
        
        return df_clean
    
    def generate_quality_report(self, output_path: str = 'data_quality_report.json'):
        """Generate and save quality report"""
        if not self.quality_report:
            logger.warning("No quality report available. Run check_data_quality first.")
            return
        
        import json
        
        with open(output_path, 'w') as f:
            json.dump(self.quality_report, f, indent=2, default=str)
        
        logger.info(f"Quality report saved to {output_path}")


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Data Quality Checker')
    parser.add_argument('--input', required=True, help='Input CSV file')
    parser.add_argument('--output', help='Output cleaned CSV file')
    parser.add_argument('--report', default='quality_report.json', help='Quality report output')
    
    args = parser.parse_args()
    
    # Load data
    df = pd.read_csv(args.input)
    
    # Check quality
    checker = DataQualityChecker()
    report = checker.check_data_quality(df)
    
    # Print summary
    logger.info(f"\nData Quality Score: {report['quality_score']:.2f}/100")
    logger.info(f"Total issues found: {len(report.get('issues', []))}")
    
    # Clean data if output specified
    if args.output:
        df_clean = checker.clean_data(df)
        df_clean.to_csv(args.output, index=False)
        logger.info(f"Cleaned data saved to {args.output}")
    
    # Save report
    checker.generate_quality_report(args.report)


if __name__ == "__main__":
    main()