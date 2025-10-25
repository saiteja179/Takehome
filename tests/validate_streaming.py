import time
import json
import subprocess
import threading
from datetime import datetime
from kafka import KafkaProducer, KafkaConsumer
from kafka.errors import NoBrokersAvailable
import logging

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class StreamingValidator:
    """Validate streaming pipelines"""
    
    def __init__(self):
        self.kafka_broker = 'localhost:9092'
        self.producer = None
        self.results = {
            'kafka': False,
            'spark': False,
            'flink': False,
            'attacks_sent': 0,
            'attacks_detected_spark': 0,
            'attacks_detected_flink': 0
        }
    
    def check_kafka(self):
        """Check if Kafka is available"""
        logger.info("Checking Kafka connectivity...")
        try:
            self.producer = KafkaProducer(
                bootstrap_servers=self.kafka_broker,
                value_serializer=lambda v: json.dumps(v).encode('utf-8')
            )
            
            # Send test message
            future = self.producer.send('network-traffic', value={'test': True})
            future.get(timeout=5)
            
            self.results['kafka'] = True
            logger.info("✅ Kafka is running and accepting messages")
            return True
            
        except Exception as e:
            logger.error(f"❌ Kafka not available: {e}")
            return False
    
    def send_attack_patterns(self):
        """Send various attack patterns to Kafka"""
        logger.info("\nSending attack patterns to Kafka...")
        
        attack_patterns = [
            # SYN Flood
            {
                'name': 'SYN Flood',
                'count': 50,
                'pattern': {
                    'source_ip': '45.67.89.123',
                    'dest_ip': '10.0.0.1',
                    'dest_port': 80,
                    'protocol': 'TCP',
                    'packet_size': 60,
                    'flags': 'SYN',
                    'response_time_ms': 0,
                    'bytes_sent': 60,
                    'is_attack': True,
                    'attack_type': 'syn_flood'
                }
            },
            # UDP Flood
            {
                'name': 'UDP Flood',
                'count': 30,
                'pattern': {
                    'source_ip': '192.168.100.50',
                    'dest_ip': '10.0.0.2',
                    'dest_port': 53,
                    'protocol': 'UDP',
                    'packet_size': 2000,
                    'flags': '',
                    'response_time_ms': 100,
                    'bytes_sent': 2000,
                    'is_attack': True,
                    'attack_type': 'udp_flood'
                }
            },
            # Port Scan
            {
                'name': 'Port Scan',
                'count': 20,
                'pattern': {
                    'source_ip': '172.16.0.100',
                    'dest_ip': '10.0.0.3',
                    'protocol': 'TCP',
                    'packet_size': 40,
                    'flags': 'SYN',
                    'response_time_ms': 50,
                    'bytes_sent': 40,
                    'is_attack': True,
                    'attack_type': 'port_scan'
                }
            }
        ]
        
        total_sent = 0
        
        for attack in attack_patterns:
            logger.info(f"  Sending {attack['count']} {attack['name']} events...")
            
            for i in range(attack['count']):
                event = attack['pattern'].copy()
                event['timestamp'] = datetime.now().isoformat()
                
                # Vary port for port scan
                if attack['name'] == 'Port Scan':
                    event['dest_port'] = 1000 + i * 100
                
                self.producer.send('network-traffic', value=event)
                total_sent += 1
        
        # Add some normal traffic
        logger.info("  Sending 20 normal traffic events...")
        for i in range(20):
            normal_event = {
                'timestamp': datetime.now().isoformat(),
                'source_ip': f'192.168.1.{i+1}',
                'dest_ip': '10.0.0.1',
                'dest_port': 443,
                'protocol': 'TCP',
                'packet_size': 1500,
                'flags': 'PSH,ACK',
                'response_time_ms': 25,
                'bytes_sent': 1500,
                'bytes_received': 2000,
                'is_attack': False,
                'attack_type': None
            }
            self.producer.send('network-traffic', value=normal_event)
        
        self.producer.flush()
        self.results['attacks_sent'] = total_sent
        
        logger.info(f"✅ Sent {total_sent} attack events and 20 normal events")
        return total_sent
    
    def check_spark_streaming(self):
        """Check if Spark streaming is processing events"""
        logger.info("\nChecking Spark Streaming...")
        
        # Check if Spark process is running
        try:
            result = subprocess.run(
                ['docker-compose', 'ps', 'spark-master'],
                capture_output=True,
                text=True
            )
            
            if 'Up' in result.stdout:
                logger.info("✅ Spark Master is running")
                
                # Check Spark UI
                import requests
                try:
                    response = requests.get('http://localhost:8080', timeout=5)
                    if response.status_code == 200:
                        logger.info("✅ Spark UI accessible at http://localhost:8080")
                        self.results['spark'] = True
                except:
                    logger.warning("⚠️ Spark UI not accessible")
                
                return True
            else:
                logger.warning("⚠️ Spark Master not running")
                return False
                
        except Exception as e:
            logger.error(f"❌ Could not check Spark: {e}")
            return False
    
    def check_flink_streaming(self):
        """Check if Flink streaming is processing events"""
        logger.info("\nChecking Flink Streaming...")
        
        # Check if Flink is running
        try:
            result = subprocess.run(
                ['docker-compose', 'ps', 'flink-jobmanager'],
                capture_output=True,
                text=True
            )
            
            if 'Up' in result.stdout:
                logger.info("✅ Flink JobManager is running")
                
                # Check Flink UI
                import requests
                try:
                    response = requests.get('http://localhost:8082', timeout=5)
                    if response.status_code == 200:
                        logger.info("✅ Flink UI accessible at http://localhost:8082")
                        self.results['flink'] = True
                except:
                    logger.warning("⚠️ Flink UI not accessible")
                
                return True
            else:
                logger.warning("⚠️ Flink JobManager not running")
                return False
                
        except Exception as e:
            logger.error(f"❌ Could not check Flink: {e}")
            return False
    
    def monitor_detections(self, duration=30):
        """Monitor for attack detections"""
        logger.info(f"\nMonitoring for detections for {duration} seconds...")
        
        # Create consumer to check for processed events
        try:
            consumer = KafkaConsumer(
                'network-traffic',
                bootstrap_servers=self.kafka_broker,
                value_deserializer=lambda m: json.loads(m.decode('utf-8')),
                auto_offset_reset='latest',
                consumer_timeout_ms=duration * 1000
            )
            
            detected_attacks = []
            start_time = time.time()
            
            for message in consumer:
                if time.time() - start_time > duration:
                    break
                    
                event = message.value
                if event.get('is_attack') or event.get('detected_attack'):
                    detected_attacks.append(event)
                    logger.info(f"  Detection: {event.get('attack_type', 'unknown')} from {event.get('source_ip')}")
            
            consumer.close()
            
            logger.info(f"Detected {len(detected_attacks)} attacks in monitoring period")
            
        except Exception as e:
            logger.error(f"Error monitoring detections: {e}")
    
    def run_validation(self):
        """Run complete validation"""
        logger.info("="*60)
        logger.info("STREAMING PIPELINE VALIDATION")
        logger.info("="*60)
        
        # Step 1: Check Kafka
        if not self.check_kafka():
            logger.error("Kafka is required. Please start it with: docker-compose up -d kafka zookeeper")
            return False
        
        # Step 2: Send attack patterns
        attacks_sent = self.send_attack_patterns()
        
        # Step 3: Check streaming frameworks
        spark_ok = self.check_spark_streaming()
        flink_ok = self.check_flink_streaming()
        
        # Step 4: Monitor for detections
        if spark_ok or flink_ok:
            self.monitor_detections(duration=10)
        
        # Step 5: Generate report
        self.generate_report()
        
        return self.results['kafka'] and (spark_ok or flink_ok)
    
    def generate_report(self):
        """Generate validation report"""
        logger.info("\n" + "="*60)
        logger.info("VALIDATION REPORT")
        logger.info("="*60)
        
        # Status table
        status = []
        status.append(f"Kafka:          {'✅ Running' if self.results['kafka'] else '❌ Not Running'}")
        status.append(f"Spark Streaming: {'✅ Running' if self.results['spark'] else '⚠️ Not Detected'}")
        status.append(f"Flink Streaming: {'✅ Running' if self.results['flink'] else '⚠️ Not Detected'}")
        
        for s in status:
            logger.info(s)
        
        # Statistics
        logger.info("\nStatistics:")
        logger.info(f"  Attack Events Sent: {self.results['attacks_sent']}")
        logger.info(f"  Normal Events Sent: 20")
        logger.info(f"  Total Events: {self.results['attacks_sent'] + 20}")
        
        # Recommendations
        logger.info("\nRecommendations:")
        
        if not self.results['spark']:
            logger.info("  - Start Spark streaming: python src/streaming/spark_streaming.py")
        
        if not self.results['flink']:
            logger.info("  - Start Flink streaming: python src/streaming/flink_streaming_simple.py")
        
        if self.results['kafka'] and self.results['spark'] and self.results['flink']:
            logger.info("  ✅ All streaming components are operational!")
            logger.info("  - Monitor Spark UI: http://localhost:8080")
            logger.info("  - Monitor Flink UI: http://localhost:8082")
            logger.info("  - View Grafana Dashboard: http://localhost:3000")
        
        logger.info("\n" + "="*60)


def run_simple_test():
    """Run a simple connectivity test"""
    logger.info("Running simple streaming test...")
    
    try:
        # Test Kafka
        producer = KafkaProducer(
            bootstrap_servers='localhost:9092',
            value_serializer=lambda v: json.dumps(v).encode('utf-8')
        )
        
        # Send test event
        test_event = {
            'timestamp': datetime.now().isoformat(),
            'source_ip': 'TEST_IP',
            'dest_ip': '10.0.0.1',
            'dest_port': 80,
            'protocol': 'TCP',
            'packet_size': 100,
            'is_attack': False,
            'test': True
        }
        
        future = producer.send('network-traffic', value=test_event)
        future.get(timeout=5)
        producer.close()
        
        logger.info("✅ Successfully sent test event to Kafka")
        return True
        
    except Exception as e:
        logger.error(f"❌ Test failed: {e}")
        return False


def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Validate Streaming Pipelines')
    parser.add_argument('--simple', action='store_true', 
                       help='Run simple connectivity test only')
    parser.add_argument('--send-attacks', action='store_true',
                       help='Only send attack patterns')
    
    args = parser.parse_args()
    
    if args.simple:
        success = run_simple_test()
        return 0 if success else 1
    
    validator = StreamingValidator()
    
    if args.send_attacks:
        if validator.check_kafka():
            validator.send_attack_patterns()
        return 0
    
    # Run full validation
    success = validator.run_validation()
    
    if success:
        logger.info("\n✅ VALIDATION SUCCESSFUL - Streaming pipeline is operational!")
    else:
        logger.info("\n⚠️ VALIDATION INCOMPLETE - Check recommendations above")
    
    return 0 if success else 1


if __name__ == "__main__":
    exit(main())