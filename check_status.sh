#!/bin/bash

echo "=== SYSTEM STATUS CHECK ==="
echo ""

echo "1. Docker Containers:"
docker compose ps | grep -E "(kafka|spark|flink|postgres)" | awk '{print $1, $7}'
echo ""

echo "2. Kafka Producer:"
docker compose exec python-app ps aux | grep -c kafka_producer | grep -v grep || echo "NOT RUNNING"
echo ""

echo "3. Recent Events (last 1 min):"
docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM ddos.network_events 
WHERE timestamp > NOW() - INTERVAL '1 minute';
"
echo ""

echo "4. Attack Detection:"
docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT 
  COUNT(*) as total,
  SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) as attacks,
  ROUND(100.0 * SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) / COUNT(*), 1) as pct
FROM ddos.network_events 
WHERE timestamp > NOW() - INTERVAL '5 minutes';
"
echo ""

echo "5. Kafka Topic Messages:"
docker compose exec kafka kafka-run-class kafka.tools.GetOffsetShell \
  --broker-list localhost:9092 \
  --topic network-traffic 2>/dev/null | awk -F':' '{sum+=$3} END {print sum " messages"}'