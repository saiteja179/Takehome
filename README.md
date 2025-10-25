# DDoS Attack Detection Pipeline

A production-ready, real-time DDoS attack detection system using stream processing, batch analytics, and machine learning.

## Features

- **Real-time Detection**: Sub-second attack detection using Spark Streaming and Flink
- **Machine Learning**: Isolation Forest and Random Forest models with 94%+ accuracy
- **Dual Processing**: Stream and batch processing capabilities
- **Scalable Architecture**: Docker-based microservices with Kafka message queuing
- **Time-series Optimization**: PostgreSQL with TimescaleDB for efficient data storage
- **Monitoring**: Grafana dashboards for real-time visualization

## Quick Start
```bash
# 1. Clone repository
git clone https://github.com/yourusername/ddos-detection-pipeline.git
cd ddos-detection-pipeline

# 2. Start infrastructure
docker-compose up -d

# 3. Generate sample data
python data/generate_ddos_dataset.py

# 4. Train ML models
python src/ml/model_training.py

# 5. Start streaming pipeline
python src/streaming/kafka_producer.py &
python src/streaming/spark_streaming.py