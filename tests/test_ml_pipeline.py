#!/usr/bin/env python3
"""
Unit tests for ML pipeline components
"""

import unittest
from unittest.mock import Mock, patch
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from ml.feature_engineering import FeatureEngineer
from ml.model_training import DDoSModelTrainer
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import tempfile
import json


class TestFeatureEngineering(unittest.TestCase):
    """Test feature engineering functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.fe = FeatureEngineer()
        self.test_df = pd.DataFrame({
            'timestamp': pd.date_range('2024-01-01', periods=100, freq='1min'),
            'source_ip': ['192.168.1.1'] * 50 + ['192.168.1.2'] * 50,
            'dest_ip': ['10.0.1.1'] * 100,
            'source_port': np.random.randint(1024, 65535, 100),
            'dest_port': np.random.choice([80, 443, 22], 100),
            'protocol': np.random.choice(['TCP', 'UDP'], 100),
            'packet_size': np.random.randint(20, 1500, 100),
            'response_time_ms': np.random.uniform(0, 100, 100),
            'bytes_sent': np.random.randint(100, 10000, 100),
            'bytes_received': np.random.randint(100, 10000, 100),
            'flags': np.random.choice(['SYN', 'ACK', 'SYN,ACK', ''], 100),
            'is_attack': np.random.choice([0, 1], 100, p=[0.9, 0.1])
        })
    
    def test_create_basic_features(self):
        """Test basic feature creation"""
        df_features = self.fe.create_basic_features(self.test_df.copy())
        
        # Check new features exist
        self.assertIn('hour', df_features.columns)
        self.assertIn('day_of_week', df_features.columns)
        self.assertIn('is_weekend', df_features.columns)
        self.assertIn('is_tcp', df_features.columns)
        self.assertIn('bytes_ratio', df_features.columns)
    
    def test_create_aggregated_features(self):
        """Test aggregated feature creation"""
        df_agg = self.fe.create_aggregated_features(self.test_df.copy())
        
        # Check aggregated features exist
        self.assertTrue(any('source_ip_' in col for col in df_agg.columns))
        self.assertGreater(len(df_agg.columns), len(self.test_df.columns))
    
    def test_encode_categorical_features(self):
        """Test categorical encoding"""
        df_encoded = self.fe.encode_categorical_features(self.test_df.copy())
        
        # Check encoded features exist
        self.assertIn('protocol_encoded', df_encoded.columns)
        self.assertIn('protocol_freq', df_encoded.columns)
    
    def test_scale_features(self):
        """Test feature scaling"""
        df_scaled = self.fe.scale_features(self.test_df.copy())
        
        # Check scaling worked
        numeric_cols = df_scaled.select_dtypes(include=[np.number]).columns
        for col in numeric_cols:
            if not df_scaled[col].isna().all():
                # Check approximate standard scaling
                self.assertAlmostEqual(df_scaled[col].mean(), 0, places=0)
    
    def test_engineer_features_pipeline(self):
        """Test complete feature engineering pipeline"""
        df_engineered = self.fe.engineer_features(self.test_df.copy())
        
        # Check that features were added
        self.assertGreater(len(df_engineered.columns), len(self.test_df.columns))
        
        # Check no critical data loss
        self.assertEqual(len(df_engineered), len(self.test_df))


class TestModelTraining(unittest.TestCase):
    """Test model training functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.trainer = DDoSModelTrainer()
        
        # Create test data
        np.random.seed(42)
        self.X = pd.DataFrame({
            'feature1': np.random.randn(1000),
            'feature2': np.random.randn(1000),
            'feature3': np.random.randn(1000),
            'feature4': np.random.randn(1000),
            'feature5': np.random.randn(1000)
        })
        
        # Create imbalanced target
        self.y = pd.Series(np.random.choice([0, 1], 1000, p=[0.9, 0.1]))
    
    def test_split_data(self):
        """Test data splitting"""
        X_train, X_val, X_test, y_train, y_val, y_test = self.trainer.split_data(self.X, self.y)
        
        # Check sizes
        self.assertEqual(len(X_train) + len(X_val) + len(X_test), len(self.X))
        self.assertAlmostEqual(len(X_test) / len(self.X), 0.2, places=1)
        
        # Check stratification
        self.assertAlmostEqual(y_train.mean(), self.y.mean(), places=1)
        self.assertAlmostEqual(y_test.mean(), self.y.mean(), places=1)
    
    def test_handle_class_imbalance(self):
        """Test class imbalance handling"""
        X_balanced, y_balanced = self.trainer.handle_class_imbalance(self.X, self.y)
        
        # Check that classes are more balanced
        original_ratio = self.y.value_counts()[1] / self.y.value_counts()[0]
        balanced_ratio = y_balanced.value_counts()[1] / y_balanced.value_counts()[0]
        
        self.assertGreater(balanced_ratio, original_ratio)
        self.assertGreater(len(X_balanced), len(self.X))
    
    @patch('ml.model_training.IsolationForest')
    def test_train_isolation_forest(self, mock_model):
        """Test Isolation Forest training"""
        mock_instance = Mock()
        mock_instance.score_samples.return_value = np.random.randn(len(self.X))
        mock_model.return_value = mock_instance
        
        X_train, X_val = self.X[:800], self.X[800:]
        results = self.trainer.train_isolation_forest(X_train, X_val)
        
        self.assertIn('train_anomaly_scores', results)
        self.assertIn('val_anomaly_scores', results)
        mock_instance.fit.assert_called_once()
    
    def test_train_random_forest(self):
        """Test Random Forest training"""
        X_train, X_val = self.X[:800], self.X[800:]
        y_train, y_val = self.y[:800], self.y[800:]
        
        results = self.trainer.train_random_forest(X_train, X_val, y_train, y_val)
        
        self.assertIn('val_accuracy', results)
        self.assertIn('val_f1', results)
        self.assertIn('val_roc_auc', results)
        self.assertIn('confusion_matrix', results)
        self.assertIn('feature_importance', results)
        
        # Check model is stored
        self.assertIn('random_forest', self.trainer.models)
        self.assertIsInstance(self.trainer.models['random_forest'], RandomForestClassifier)
    
    def test_evaluate_models(self):
        """Test model evaluation"""
        # Train a simple model first
        X_train, X_val = self.X[:800], self.X[800:]
        y_train, y_val = self.y[:800], self.y[800:]
        
        self.trainer.train_random_forest(X_train, X_val, y_train, y_val)
        
        # Evaluate
        X_test = self.X[900:]
        y_test = self.y[900:]
        
        evaluation_results = self.trainer.evaluate_models(X_test, y_test)
        
        self.assertIn('random_forest', evaluation_results)
        self.assertIn('accuracy', evaluation_results['random_forest'])
        self.assertIn('f1', evaluation_results['random_forest'])


class TestAlertManager(unittest.TestCase):
    """Test alert management functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        from utils.alerting import AlertManager
        self.manager = AlertManager()
        
        self.test_detection = {
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.1.1',
            'attack_type': 'SYN_FLOOD',
            'confidence': 0.85,
            'anomaly_score': -1.2,
            'requests_per_minute': 200,
            'unique_ports': 10,
            'bytes_ratio': 0.1
        }
    
    def test_create_alert(self):
        """Test alert creation"""
        alert = self.manager.create_alert(self.test_detection)
        
        self.assertIsNotNone(alert)
        self.assertIn('alert_id', alert)
        self.assertIn('severity', alert)
        self.assertEqual(alert['attack_type'], 'SYN_FLOOD')
        self.assertEqual(alert['status'], 'NEW')
    
    def test_determine_severity(self):
        """Test severity determination"""
        # High confidence
        high_detection = self.test_detection.copy()
        high_detection['confidence'] = 0.95
        severity = self.manager._determine_severity(high_detection)
        self.assertEqual(severity, 'CRITICAL')
        
        # Low confidence
        low_detection = self.test_detection.copy()
        low_detection['confidence'] = 0.4
        severity = self.manager._determine_severity(low_detection)
        self.assertIn(severity, ['LOW', 'MEDIUM'])
    
    def test_rate_limiting(self):
        """Test rate limiting"""
        # Should allow first alert
        self.assertTrue(self.manager._check_rate_limit('192.168.1.1'))
        
        # Add many alerts for same IP
        for _ in range(10):
            self.manager._check_rate_limit('192.168.1.1')
        
        # Should eventually block
        # (depends on configuration)
    
    def test_update_alert_status(self):
        """Test alert status updates"""
        alert = self.manager.create_alert(self.test_detection)
        alert_id = alert['alert_id']
        
        # Update status
        self.manager.update_alert_status(alert_id, 'ACKNOWLEDGED')
        
        # Check it's removed from active alerts
        self.assertNotIn(alert_id, self.manager.active_alerts)
    
    def test_get_alert_statistics(self):
        """Test alert statistics"""
        # Create some alerts
        for i in range(5):
            detection = self.test_detection.copy()
            detection['source_ip'] = f'192.168.1.{i}'
            self.manager.create_alert(detection)
        
        stats = self.manager.get_alert_statistics()
        
        self.assertIn('total_alerts', stats)
        self.assertIn('active_alerts_count', stats)
        self.assertEqual(stats['total_alerts'], 5)


if __name__ == '__main__':
    unittest.main()