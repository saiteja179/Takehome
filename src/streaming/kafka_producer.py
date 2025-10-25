from kafka import KafkaProducer
from kafka.errors import KafkaError
import pandas as pd
import numpy as np
import json
import time
import logging
import argparse
from datetime import datetime
import sys
import os

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class NetworkTrafficProducer:
    """Produces events to Kafka"""
    
    def __init__(self, 
                 bootstrap_servers: str = 'kafka:9092',
                 topic: str = 'network-traffic',
                 data_file: str = 'network_traffic.csv',
                 batch_size: int = 100,
                 events_per_second: int = 1000):
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self.data_file = data_file
        self.batch_size = batch_size
        self.events_per_second = events_per_second
        self.sleep_time = batch_size / events_per_second
        self.producer = self._create_producer_with_retry()
        self.data = self._load_data()
        self.total_events = len(self.data)
        self.current_index = 0
        self.stats = {
            'events_sent': 0,
            'events_failed': 0,
            'batches_sent': 0,
            'start_time': None
        }
        logger.info(f"Producer initialized with {self.total_events} events")
    
    def _create_producer_with_retry(self, max_retries: int = 5):
        """Kafka retry logic"""
        for attempt in range(max_retries):
            try:
                producer = KafkaProducer(
                    bootstrap_servers=self.bootstrap_servers,
                    value_serializer=lambda v: json.dumps(v, default=self._json_serializer).encode('utf-8'),
                    key_serializer=lambda k: k.encode('utf-8') if k else None,
                    acks='all',
                    retries=3,
                    max_in_flight_requests_per_connection=5,
                    compression_type='snappy',
                    batch_size=16384,
                    linger_ms=10,
                    buffer_memory=33554432,
                    api_version=(2, 0, 0))
                logger.info(f"Connected to Kafka broker at {self.bootstrap_servers}")
                return producer
            except Exception as e:
                logger.warning(f"Attempt {attempt + 1} failed: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)  # Exponential backoff
                else:
                    logger.error("Failed to connect to Kafka broker")
                    raise
    
    def _json_serializer(self, obj):
        """Custom JSON serializer for numpy types"""
        if isinstance(obj, np.integer):
            return int(obj)
        elif isinstance(obj, np.floating):
            return float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        elif pd.isna(obj):
            return None
        return str(obj)
    
    def _load_data(self) -> pd.DataFrame:
        """Load data from CSV"""
        logger.info(f"Loading data from {self.data_file}")
        if not os.path.exists(self.data_file):
            logger.error(f"Data file not found: {self.data_file}")
            raise FileNotFoundError(f"Data file not found: {self.data_file}")
        df = pd.read_csv(self.data_file)
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df = df.dropna(subset=['timestamp'])
            df = df.sort_values('timestamp')
        logger.info(f"Loaded {len(df)} records")
        null_counts = df.isnull().sum()
        if null_counts.sum() > 0:
            logger.warning(f"Data contains {null_counts.sum()} null values")
        return df
    
    def _prepare_event(self, row) -> dict:
        """Prepare event data, converting all numpy types to native Python types"""
        event = {}
        for key, value in row.items():
            if pd.isna(value) or str(value).lower() == 'nan':
                event[key] = None
            elif key == 'timestamp' and hasattr(value, 'isoformat'):
                event[key] = value.isoformat()
            elif isinstance(value, (np.integer, np.int64, np.int32, np.int16, np.int8)):
                event[key] = int(value)
            elif isinstance(value, (np.floating, np.float64, np.float32)):
                event[key] = float(value)
            elif isinstance(value, np.ndarray):
                event[key] = value.tolist()
            elif isinstance(value, (np.bool_, bool)):
                event[key] = bool(value)
            else:
                event[key] = value
        
        event['producer_timestamp'] = datetime.now().isoformat()
        event['event_index'] = int(self.current_index)
        return event
    
    def send_batch(self):
        batch_start = self.current_index
        batch_end = min(self.current_index + self.batch_size, self.total_events)
        if batch_start >= self.total_events:
            return False
        success_count = 0
        error_count = 0
        for i in range(batch_start, batch_end):
            try:
                row = self.data.iloc[i]
                event = self._prepare_event(row)
                key = event.get('source_ip', None)
                future = self.producer.send(
                    self.topic,
                    key=key,
                    value=event
                )
                success_count += 1
                self.stats['events_sent'] += 1
            except Exception as e:
                logger.error(f"Error sending event {i}: {e}")
                error_count += 1
                self.stats['events_failed'] += 1
        self.producer.flush()
        self.current_index = batch_end
        self.stats['batches_sent'] += 1
        logger.info(f"Batch {self.stats['batches_sent']}: "
                   f"Sent {success_count} events, "
                   f"Failed {error_count}, "
                   f"Progress: {self.current_index}/{self.total_events}")
        return True
    
    def stream_continuous(self, loop: bool = True):
        logger.info(f"Starting continuous streaming at {self.events_per_second} events/sec")
        self.stats['start_time'] = datetime.now()
        try:
            while True:
                has_more = self.send_batch()
                if not has_more:
                    if loop:
                        logger.info("Restarting from beginning...")
                        self.current_index = 0
                    else:
                        logger.info("Completed streaming all data")
                        break
                time.sleep(self.sleep_time)
                if self.stats['batches_sent'] % 10 == 0:
                    self._print_stats()
        except KeyboardInterrupt:
            logger.info("Streaming interrupted by user")
        finally:
            self._cleanup()
    
    def stream_realtime(self):
        """Stream data simulating real-time based on timestamps"""
        logger.info("Starting real-time simulation streaming")
        
        if 'timestamp' not in self.data.columns:
            logger.warning("No timestamp column found, falling back to continuous streaming")
            return self.stream_continuous(loop=False)
        
        self.stats['start_time'] = datetime.now()
        
        try:
            base_time = pd.Timestamp.now()
            first_event_time = self.data.iloc[0]['timestamp']
            
            for i in range(len(self.data)):
                row = self.data.iloc[i]
                event = self._prepare_event(row)
                
                # Calculate delay based on timestamp
                event_time = row['timestamp']
                time_offset = (event_time - first_event_time).total_seconds()
                target_time = base_time + pd.Timedelta(seconds=time_offset)
                
                # Wait until target time
                while pd.Timestamp.now() < target_time:
                    time.sleep(0.01)
                
                # Send event
                try:
                    key = event.get('source_ip', None)
                    self.producer.send(self.topic, key=key, value=event)
                    self.stats['events_sent'] += 1
                    
                    if self.stats['events_sent'] % 100 == 0:
                        self.producer.flush()
                        logger.info(f"Sent {self.stats['events_sent']} events")
                        
                except Exception as e:
                    logger.error(f"Error sending event: {e}")
                    self.stats['events_failed'] += 1
                    
        except KeyboardInterrupt:
            logger.info("Streaming interrupted by user")
        finally:
            self._cleanup()
    
    def _print_stats(self):
        """Print streaming statistics"""
        if self.stats['start_time']:
            elapsed = (datetime.now() - self.stats['start_time']).total_seconds()
            actual_rate = self.stats['events_sent'] / elapsed if elapsed > 0 else 0
            
            logger.info(f"Statistics: "
                       f"Sent: {self.stats['events_sent']}, "
                       f"Failed: {self.stats['events_failed']}, "
                       f"Rate: {actual_rate:.1f} events/sec, "
                       f"Target: {self.events_per_second} events/sec")
    
    def _cleanup(self):
        """Cleanup resources"""
        logger.info("Cleaning up producer...")
        
        # Final statistics
        self._print_stats()
        
        # Close producer
        if self.producer:
            self.producer.flush()
            self.producer.close()
        
        logger.info("Producer shutdown complete")
    
    def test_connection(self):
        """Test Kafka connection and topic"""
        try:
            # Get metadata
            metadata = self.producer.list_topics(timeout=10)
            
            if self.topic in metadata.topics:
                logger.info(f"✅ Topic '{self.topic}' exists")
            else:
                logger.warning(f"⚠️ Topic '{self.topic}' does not exist, will be auto-created")
            
            # Send test message
            test_event = {
                'test': True,
                'timestamp': datetime.now().isoformat(),
                'message': 'Connection test successful'
            }
            
            future = self.producer.send(self.topic, value=test_event)
            future.get(timeout=10)
            
            logger.info("✅ Successfully sent test message to Kafka")
            return True
            
        except Exception as e:
            logger.error(f"❌ Connection test failed: {e}")
            return False


def main():
    parser = argparse.ArgumentParser(description='Kafka Producer for Network Traffic')
    parser.add_argument('--bootstrap-servers', default='kafka:9092',
                       help='Kafka bootstrap servers')
    parser.add_argument('--topic', default='network-traffic',
                       help='Kafka topic name')
    parser.add_argument('--data', default='network_traffic.csv',
                       help='Path to CSV data file')
    parser.add_argument('--batch-size', type=int, default=100,
                       help='Number of events per batch')
    parser.add_argument('--rate', type=int, default=1000,
                       help='Target events per second')
    parser.add_argument('--mode', choices=['continuous', 'realtime', 'test'],
                       default='continuous',
                       help='Streaming mode')
    parser.add_argument('--loop', action='store_true',
                       help='Loop data when reaching end')
    
    args = parser.parse_args()
    
    # Create producer
    producer = NetworkTrafficProducer(
        bootstrap_servers=args.bootstrap_servers,
        topic=args.topic,
        data_file=args.data,
        batch_size=args.batch_size,
        events_per_second=args.rate
    )
    
    # Run based on mode
    if args.mode == 'test':
        success = producer.test_connection()
        sys.exit(0 if success else 1)
    elif args.mode == 'realtime':
        producer.stream_realtime()
    else:  # continuous
        producer.stream_continuous(loop=args.loop)


if __name__ == "__main__":
    main()