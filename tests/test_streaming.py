#!/usr/bin/env python3
"""
Unit tests for streaming components
"""

import unittest
from unittest.mock import Mock, patch, MagicMock
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from streaming.kafka_producer import NetworkTrafficProducer
from ml.anomaly_detector import AnomalyDetector
import pandas as pd
import numpy as np
from datetime import datetime


class TestKafkaProducer(unittest.TestCase):
    """Test Kafka producer functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.test_data = pd.DataFrame({
            'timestamp': [datetime.now().isoformat()],
            'source_ip': ['192.168.1.100'],
            'dest_ip': ['10.0.1.1'],
            'source_port': [54321],
            'dest_port': [80],
            'protocol': ['TCP'],
            'packet_size': [1500],
            'is_attack': [False]
        })
    
    @patch('streaming.kafka_producer.KafkaProducer')
    def test_producer_initialization(self, mock_kafka):
        """Test producer initialization"""
        producer = NetworkTrafficProducer(
            bootstrap_servers='localhost:9092',
            topic='test-topic',
            data_file='test.csv',
            batch_size=10,
            events_per_second=100
        )
        
        self.assertEqual(producer.topic, 'test-topic')
        self.assertEqual(producer.batch_size, 10)
        self.assertEqual(producer.events_per_second, 100)
    
    @patch('streaming.kafka_producer.pd.read_csv')
    def test_load_data(self, mock_read_csv):
        """Test data loading"""
        mock_read_csv.return_value = self.test_data
        
        with patch('streaming.kafka_producer.KafkaProducer'):
            producer = NetworkTrafficProducer()
            
        self.assertEqual(len(producer.data), 1)
        self.assertIn('timestamp', producer.data.columns)
    
    def test_prepare_event(self):
        """Test event preparation"""
        with patch('streaming.kafka_producer.KafkaProducer'):
            with patch('streaming.kafka_producer.pd.read_csv', return_value=self.test_data):
                producer = NetworkTrafficProducer()
        
        row = self.test_data.iloc[0]
        event = producer._prepare_event(row)
        
        self.assertIsInstance(event, dict)
        self.assertIn('source_ip', event)
        self.assertIn('producer_timestamp', event)
        self.assertIsNone(event.get('NaN'))


class TestAnomalyDetector(unittest.TestCase):
    """Test anomaly detector functionality"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.detector = AnomalyDetector()
        self.test_event = {
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.1.1',
            'requests_per_minute': 50,
            'unique_ports': 5,
            'avg_packet_size': 1000,
            'bytes_ratio': 1.5,
            'protocol': 'TCP',
            'flags': 'SYN,ACK'
        }
    
    def test_detector_initialization(self):
        """Test detector initialization"""
        self.assertIsNotNone(self.detector.config)
        self.assertEqual(self.detector.config['alert_threshold'], -0.5)
    
    def test_extract_features(self):
        """Test feature extraction"""
        features = self.detector.extract_features(self.test_event)
        
        self.assertIsInstance(features, np.ndarray)
        self.assertEqual(features.shape[0], 1)
        self.assertTrue(features.shape[1] > 0)
    
    def test_rule_based_detection(self):
        """Test rule-based detection"""
        # Normal event
        score, prediction = self.detector._rule_based_detection(self.test_event)
        self.assertGreater(score, -1)
        self.assertEqual(prediction, 1)
        
        # Attack event
        attack_event = self.test_event.copy()
        attack_event['requests_per_minute'] = 200
        attack_event['unique_ports'] = 100
        
        score, prediction = self.detector._rule_based_detection(attack_event)
        self.assertLess(score, 0)
        self.assertEqual(prediction, -1)
    
    def test_classify_attack_type(self):
        """Test attack type classification"""
        # SYN Flood
        syn_event = self.test_event.copy()
        syn_event['flags'] = 'SYN'
        syn_event['response_time_ms'] = None
        syn_event['requests_per_minute'] = 150
        
        attack_type = self.detector._classify_attack_type(syn_event)
        self.assertEqual(attack_type, 'SYN_FLOOD')
        
        # Port Scan
        scan_event = self.test_event.copy()
        scan_event['unique_ports'] = 100
        
        attack_type = self.detector._classify_attack_type(scan_event)
        self.assertEqual(attack_type, 'PORT_SCAN')
    
    def test_detect_anomaly(self):
        """Test anomaly detection"""
        is_anomaly, confidence, attack_type = self.detector.detect_anomaly(self.test_event)
        
        self.assertIsInstance(is_anomaly, bool)
        self.assertIsInstance(confidence, float)
        self.assertIsInstance(attack_type, str)
        self.assertGreaterEqual(confidence, 0)
        self.assertLessEqual(confidence, 1)
    
    def test_batch_analysis(self):
        """Test batch analysis"""
        events = [self.test_event] * 5
        results = self.detector.analyze_batch(events)
        
        self.assertEqual(len(results), 5)
        for result in results:
            self.assertIn('is_anomaly', result)
            self.assertIn('confidence', result)
            self.assertIn('attack_type', result)


class TestDataQuality(unittest.TestCase):
    """Test data quality utilities"""
    
    def setUp(self):
        """Set up test fixtures"""
        from utils.data_quality import DataQualityChecker
        self.checker = DataQualityChecker()
        
        # Create test dataframe with quality issues
        self.test_df = pd.DataFrame({
            'source_ip': ['192.168.1.1', '999.999.999.999', None, '192.168.1.1'],
            'dest_ip': ['10.0.1.1', '10.0.1.1', '10.0.1.1', '10.0.1.1'],
            'timestamp': ['2024-01-01 00:00:00', 'INVALID', '2024-01-01 00:00:01', '2024-01-01 00:00:00'],
            'packet_size': [1500, -1, 70000, 1500],
            'response_time_ms': [10, 1000000, 50, 10]
        })
    
    def test_check_nulls(self):
        """Test null value checking"""
        null_report = self.checker._check_nulls(self.test_df)
        
        self.assertIn('total_nulls', null_report)
        self.assertIn('columns_with_nulls', null_report)
        self.assertEqual(null_report['total_nulls'], 1)
    
    def test_check_duplicates(self):
        """Test duplicate checking"""
        dup_report = self.checker._check_duplicates(self.test_df)
        
        self.assertIn('duplicate_count', dup_report)
        self.assertEqual(dup_report['duplicate_count'], 1)
    
    def test_validate_ips(self):
        """Test IP validation"""
        ip_report = self.checker._validate_ips(self.test_df)
        
        self.assertIn('source_ip', ip_report)
        self.assertEqual(ip_report['source_ip']['invalid_count'], 2)  # Invalid IP + None
    
    def test_check_value_ranges(self):
        """Test value range checking"""
        range_report = self.checker._check_value_ranges(self.test_df)
        
        self.assertIn('issues', range_report)
        self.assertTrue(len(range_report['issues']) > 0)
    
    def test_quality_score(self):
        """Test quality score calculation"""
        report = self.checker.check_data_quality(self.test_df)
        
        self.assertIn('quality_score', report)
        self.assertGreater(report['quality_score'], 0)
        self.assertLessEqual(report['quality_score'], 100)
    
    def test_clean_data(self):
        """Test data cleaning"""
        cleaned_df = self.checker.clean_data(self.test_df)
        
        # Check that invalid IPs are removed
        self.assertTrue(all(cleaned_df['source_ip'].notna()))
        
        # Check that values are clipped to valid ranges
        self.assertTrue(all(cleaned_df['packet_size'] >= 20))
        self.assertTrue(all(cleaned_df['packet_size'] <= 65535))


if __name__ == '__main__':
    unittest.main()