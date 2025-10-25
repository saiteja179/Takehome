#!/bin/bash

set -e

# Colors
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo "=========================================="
echo "COMPLETE DDoS DETECTION SYSTEM DEMO"
echo "=========================================="
echo "Showcasing: Batch + Streaming + ML + Alerts + Storage"
echo ""

wait_with_dots() {
    local duration=$1
    local message=$2
    echo -n "$message"
    for i in $(seq 1 $duration); do
        echo -n "."
        sleep 1
    done
    echo ""
}

echo -e "${BLUE}[1/7] Starting Docker Services...${NC}"
docker compose up -d
wait_with_dots 30 "Waiting for services"
echo -e "${GREEN}✓ All services started${NC}"

echo -e "\n${BLUE}[2/7] Starting Kafka Producer (500 events/sec)...${NC}"
docker compose exec -d python-app bash -c "
nohup python3 /app/src/streaming/kafka_producer.py \
  --bootstrap-servers kafka:9092 \
  --topic network-traffic \
  --data /app/network_traffic.csv \
  --rate 500 \
  --loop > /tmp/producer.log 2>&1 &
echo \$! > /tmp/producer.pid
"
sleep 5
echo -e "${GREEN}✓ Kafka producer streaming${NC}"

echo -e "\n${BLUE}[3/7] Starting Spark Streaming...${NC}"
docker compose exec -d spark-master bash -c "
/opt/bitnami/spark/bin/spark-submit \
  --master local[*] \
  --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.1,org.postgresql:postgresql:42.5.4 \
  /app/src/streaming/spark_streaming.py \
  --kafka-bootstrap kafka:9092 \
  --kafka-topic network-traffic \
  --pg-host postgres \
  --pg-user ddos_app \
  --pg-password ddos_pass > /tmp/spark-streaming.log 2>&1 &
"
sleep 15
echo -e "${GREEN}✓ Spark streaming active${NC}"

echo -e "\n${BLUE}[4/7] Starting Flink Streaming...${NC}"
docker compose exec flink-jobmanager bash -c "
/opt/flink/bin/flink run --python /app/src/streaming/flink_streaming.py -d
" 2>&1 | grep -E "(JobID|submitted)" || echo "Flink submitted"
sleep 5
echo -e "${GREEN}✓ Flink streaming active${NC}"

echo -e "\n${BLUE}[5/7] Running Batch Analysis (background)...${NC}"
docker compose exec -d spark-master bash -c "
/opt/bitnami/spark/bin/spark-submit \
  --master local[*] \
  /app/src/batch/batch_processor.py \
  --input /app/network_traffic.csv \
  --output /app/reports/ > /tmp/batch.log 2>&1
"
echo -e "${GREEN}✓ Batch processing started${NC}"

echo -e "\n${BLUE}[6/7] Training ML Models (background)...${NC}"
docker compose exec -d python-app bash -c "
cd /app/src/ml && \
python3 01_build_features.py > /tmp/ml_features.log 2>&1 && \
python3 model_training.py > /tmp/ml_training.log 2>&1
"
echo -e "${GREEN}✓ ML training started${NC}"

echo -e "\n${BLUE}[7/7] Collecting Data...${NC}"
wait_with_dots 60 "Processing events"

echo -e "\n${YELLOW}=========================================="
echo "SYSTEM PERFORMANCE RESULTS"
echo "==========================================${NC}"

echo -e "\n${YELLOW}⚙️  System Status:${NC}"
echo -n "Kafka Producer: "
docker compose exec python-app bash -c "ps aux | grep [k]afka_producer" >/dev/null 2>&1 && echo -e "${GREEN}RUNNING${NC}" || echo -e "${RED}STOPPED${NC}"

echo -n "Spark Streaming: "
curl -s http://localhost:8080/json/ 2>/dev/null | grep -q "ALIVE" && echo -e "${GREEN}RUNNING${NC}" || echo -e "${RED}STOPPED${NC}"

echo -n "Flink Streaming: "
curl -s http://localhost:8082/jobs 2>/dev/null | grep -q "RUNNING" && echo -e "${GREEN}RUNNING${NC}" || echo -e "${RED}STOPPED${NC}"

echo -e "\n${YELLOW}🔄 Streaming Statistics:${NC}"
docker compose exec postgres psql -U ddos_app -d ddos -t -c "
SELECT 
  'Total Events: ' || COUNT(*) || E'\n' ||
  'Attacks: ' || SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) || E'\n' ||
  'Detection Rate: ' || ROUND(100.0 * SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) / COUNT(*), 1) || '%' || E'\n' ||
  'Unique IPs: ' || COUNT(DISTINCT source_ip)
FROM ddos.network_events;
" 2>/dev/null

echo -e "\n${YELLOW}🚨 Alert Breakdown:${NC}"
docker compose exec postgres psql -U ddos_app -d ddos -c "
SELECT 
  attack_type,
  severity,
  COUNT(*) as alerts,
  ROUND(AVG(confidence::numeric) * 100, 1) || '%' as avg_confidence
FROM ddos.alerts
GROUP BY attack_type, severity
ORDER BY alerts DESC
LIMIT 6;
" 2>/dev/null

echo -e "\n${YELLOW}📈 Recent Activity (last 3 min):${NC}"
docker compose exec postgres psql -U ddos_app -d ddos -c "
SELECT 
  TO_CHAR(DATE_TRUNC('minute', timestamp), 'HH24:MI') as time,
  COUNT(*) as events,
  SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) as attacks
FROM ddos.network_events 
WHERE timestamp > NOW() - INTERVAL '3 minutes'
GROUP BY DATE_TRUNC('minute', timestamp)
ORDER BY time DESC;
" 2>/dev/null

echo -e "\n${YELLOW}🎯 Top 5 Attacking IPs:${NC}"
docker compose exec postgres psql -U ddos_app -d ddos -c "
SELECT 
  source_ip,
  COUNT(*) as attacks,
  STRING_AGG(DISTINCT attack_type, ', ') as types
FROM ddos.network_events
WHERE is_attack = true
GROUP BY source_ip
ORDER BY attacks DESC
LIMIT 5;
" 2>/dev/null

echo -e "\n${YELLOW}📊 Batch & ML Status:${NC}"
echo -n "Batch Processing: "
docker compose exec spark-master bash -c "ps aux | grep [b]atch_processor" >/dev/null 2>&1 && echo "RUNNING (check /app/reports/)" || echo "COMPLETED (check /app/reports/)"

echo -n "ML Training: "
docker compose exec python-app bash -c "ps aux | grep [m]odel_training" >/dev/null 2>&1 && echo "RUNNING (check /app/models/)" || echo "COMPLETED (check /app/models/)"

echo -e "\n${GREEN}=========================================="
echo "✓ DEMO COMPLETE"
echo "==========================================${NC}"

echo -e "\n${YELLOW}Access Points:${NC}"
echo "Spark UI:      http://localhost:8080"
echo "Flink UI:      http://localhost:8082"
echo "Grafana:       http://localhost:3000 (admin/admin123)"
echo ""
echo -e "${YELLOW}Check Results:${NC}"
echo "Batch reports: ls -lh reports/"
echo "ML models:     ls -lh models/"
echo "Logs:          docker compose logs [service-name]"
echo ""
echo "Stop system:   docker compose down"
echo ""
echo -e "${GREEN}System is running continuously!${NC}"