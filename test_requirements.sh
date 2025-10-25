#!/bin/bash

# Automated Requirements Test Runner
# Tests all assignment requirements and generates a report

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASSED=0
FAILED=0
WARNINGS=0

test_result() {
    local name="$1"
    local result="$2"
    
    if [ "$result" = "PASS" ]; then
        echo -e "${GREEN}✓${NC} $name"
        ((PASSED++))
    elif [ "$result" = "WARN" ]; then
        echo -e "${YELLOW}⚠${NC} $name"
        ((WARNINGS++))
    else
        echo -e "${RED}✗${NC} $name"
        ((FAILED++))
    fi
}

echo "════════════════════════════════════════════════════════"
echo "   DDoS Detection - Requirements Testing Suite"
echo "════════════════════════════════════════════════════════"
echo ""

# ============================================
# CORE REQUIREMENTS
# ============================================
echo -e "${BLUE}CORE REQUIREMENTS${NC}"
echo "─────────────────────────────────────"

# Test 1: Stream Processing - Real-time Events
EVENT_COUNT=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM ddos.network_events 
WHERE timestamp > NOW() - INTERVAL '2 minutes';" 2>/dev/null | tr -d ' ')

if [ "$EVENT_COUNT" -gt 100 ]; then
    test_result "Stream Processing: Real-time events flowing" "PASS"
else
    test_result "Stream Processing: Real-time events flowing (found: $EVENT_COUNT)" "FAIL"
fi

# Test 2: Attack Detection
ALERT_COUNT=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM ddos.alerts 
WHERE timestamp > NOW() - INTERVAL '5 minutes';" 2>/dev/null | tr -d ' ')

if [ "$ALERT_COUNT" -gt 10 ]; then
    test_result "Attack Detection: Alerts being generated" "PASS"
else
    test_result "Attack Detection: Alerts being generated (found: $ALERT_COUNT)" "WARN"
fi

# Test 3: Sliding Window Metrics
WINDOW_COUNT=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM ddos.ca_attack_rate_1m 
WHERE bucket > NOW() - INTERVAL '10 minutes';" 2>/dev/null | tr -d ' ')

if [ "$WINDOW_COUNT" -gt 5 ]; then
    test_result "Sliding Window: Metrics calculated" "PASS"
else
    test_result "Sliding Window: Metrics calculated (found: $WINDOW_COUNT)" "FAIL"
fi

# Test 4: Data Cleaning
NULL_IPS=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM ddos.network_events 
WHERE timestamp > NOW() - INTERVAL '10 minutes' 
AND (source_ip IS NULL OR dest_ip IS NULL);" 2>/dev/null | tr -d ' ')

if [ "$NULL_IPS" -eq 0 ]; then
    test_result "Data Cleaning: No corrupted IPs" "PASS"
else
    test_result "Data Cleaning: Found $NULL_IPS corrupted IPs" "FAIL"
fi

# Test 5: Stateful Processing
STATE_COUNT=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(DISTINCT source_ip) FROM ddos.ca_top_sources_5m 
WHERE bucket > NOW() - INTERVAL '30 minutes';" 2>/dev/null | tr -d ' ')

if [ "$STATE_COUNT" -gt 0 ]; then
    test_result "Stateful Processing: Per-IP state tracked" "PASS"
else
    test_result "Stateful Processing: Per-IP state tracked" "FAIL"
fi

# Test 6: Batch Processing
BATCH_REPORTS=$(ls -d reports/batch_report_* 2>/dev/null | wc -l)

if [ "$BATCH_REPORTS" -gt 0 ]; then
    test_result "Batch Processing: Reports generated" "PASS"
else
    test_result "Batch Processing: No reports found" "FAIL"
fi

# Test 7: Data Storage Schema
HYPERTABLES=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(*) FROM timescaledb_information.hypertables;" 2>/dev/null | tr -d ' ')

if [ "$HYPERTABLES" -gt 1 ]; then
    test_result "Data Storage: TimescaleDB schema configured" "PASS"
else
    test_result "Data Storage: TimescaleDB schema not found" "FAIL"
fi

# Test 8: Alerting Logic
ATTACK_TYPES=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(DISTINCT attack_type) FROM ddos.alerts 
WHERE timestamp > NOW() - INTERVAL '10 minutes';" 2>/dev/null | tr -d ' ')

if [ "$ATTACK_TYPES" -gt 2 ]; then
    test_result "Alerting Logic: Multiple attack types detected" "PASS"
else
    test_result "Alerting Logic: Limited attack diversity (found: $ATTACK_TYPES)" "WARN"
fi

echo ""

# ============================================
# BONUS POINTS
# ============================================
echo -e "${BLUE}BONUS POINTS${NC}"
echo "─────────────────────────────────────"

# Test 9: Multiple Technologies (Spark + Flink)
SPARK_STATUS=$(curl -s http://localhost:8080/json/ 2>/dev/null | grep -o '"status":"[^"]*"' | cut -d'"' -f4)
FLINK_STATUS=$(curl -s http://localhost:8082/jobs 2>/dev/null | grep -o '"state":"RUNNING"' | wc -l)

if [ "$SPARK_STATUS" = "ALIVE" ] && [ "$FLINK_STATUS" -gt 0 ]; then
    test_result "Multiple Technologies: Spark + Flink running" "PASS"
elif [ "$SPARK_STATUS" = "ALIVE" ]; then
    test_result "Multiple Technologies: Only Spark running" "WARN"
else
    test_result "Multiple Technologies: Neither Spark nor Flink detected" "FAIL"
fi

# Test 10: ML Feature Engineering
if [ -f "data/ml/features_meta.json" ]; then
    FEATURE_COUNT=$(cat data/ml/features_meta.json | grep -o '"n_features":[0-9]*' | cut -d':' -f2)
    if [ "$FEATURE_COUNT" -gt 30 ]; then
        test_result "ML Features: $FEATURE_COUNT features engineered" "PASS"
    else
        test_result "ML Features: Only $FEATURE_COUNT features" "WARN"
    fi
else
    test_result "ML Features: features_meta.json not found" "FAIL"
fi

# Test 11: ML Models Trained
RF_MODELS=$(ls models/random_forest_*.pkl 2>/dev/null | wc -l)
IF_MODELS=$(ls models/isolation_forest_*.pkl 2>/dev/null | wc -l)

if [ "$RF_MODELS" -gt 0 ] && [ "$IF_MODELS" -gt 0 ]; then
    test_result "ML Models: Random Forest + Isolation Forest trained" "PASS"
elif [ "$RF_MODELS" -gt 0 ] || [ "$IF_MODELS" -gt 0 ]; then
    test_result "ML Models: Only 1 model type found" "WARN"
else
    test_result "ML Models: No models found" "FAIL"
fi

# Test 12: ML Integration (diverse confidence scores)
UNIQUE_CONF=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT COUNT(DISTINCT ROUND(confidence::numeric, 2)) FROM ddos.alerts 
WHERE timestamp > NOW() - INTERVAL '10 minutes';" 2>/dev/null | tr -d ' ')

if [ "$UNIQUE_CONF" -gt 10 ]; then
    test_result "ML Integration: Diverse confidence scores ($UNIQUE_CONF unique)" "PASS"
elif [ "$UNIQUE_CONF" -gt 3 ]; then
    test_result "ML Integration: Some diversity ($UNIQUE_CONF unique values)" "WARN"
else
    test_result "ML Integration: Hardcoded values detected ($UNIQUE_CONF unique)" "FAIL"
fi

# Test 13: Performance Optimization
THROUGHPUT=$(docker compose exec -T postgres psql -U ddos_app -d ddos -t -c "
SELECT ROUND(COUNT(*) / EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp)))) 
FROM ddos.network_events WHERE timestamp > NOW() - INTERVAL '5 minutes';" 2>/dev/null | tr -d ' ')

if [ "$THROUGHPUT" -gt 100 ]; then
    test_result "Performance: $THROUGHPUT events/sec throughput" "PASS"
elif [ "$THROUGHPUT" -gt 50 ]; then
    test_result "Performance: $THROUGHPUT events/sec (acceptable)" "WARN"
else
    test_result "Performance: Low throughput ($THROUGHPUT events/sec)" "FAIL"
fi

# Test 14: Grafana Visualization
GRAFANA_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:3000/api/health)

if [ "$GRAFANA_STATUS" = "200" ]; then
    test_result "Visualization: Grafana accessible" "PASS"
else
    test_result "Visualization: Grafana not accessible" "FAIL"
fi

# Test 15: Monitoring (Prometheus)
PROM_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:9090/api/v1/targets)

if [ "$PROM_STATUS" = "200" ]; then
    test_result "Monitoring: Prometheus configured" "PASS"
else
    test_result "Monitoring: Prometheus not accessible" "WARN"
fi

echo ""

# ============================================
# DELIVERABLES
# ============================================
echo -e "${BLUE}DELIVERABLES${NC}"
echo "─────────────────────────────────────"

# Test 16: Clean Code Structure
if [ -d "src/streaming" ] && [ -d "src/ml" ] && [ -d "src/batch" ]; then
    test_result "Code Structure: Organized folders" "PASS"
else
    test_result "Code Structure: Missing folders" "FAIL"
fi

# Test 17: README
if [ -f "README.md" ] && [ $(wc -l < README.md) -gt 30 ]; then
    test_result "Documentation: README.md present" "PASS"
else
    test_result "Documentation: README.md incomplete" "FAIL"
fi

# Test 18: Analysis Results
if [ "$BATCH_REPORTS" -gt 0 ] && [ -f "reports/batch_report_"*/analysis_dashboard.png 2>/dev/null ]; then
    test_result "Results: Visualizations generated" "PASS"
else
    test_result "Results: Missing visualizations" "WARN"
fi

# Test 19: .gitignore
if [ -f ".gitignore" ]; then
    test_result "Repository: .gitignore configured" "PASS"
else
    test_result "Repository: .gitignore missing" "WARN"
fi

echo ""
echo "════════════════════════════════════════════════════════"
echo "   TEST SUMMARY"
echo "════════════════════════════════════════════════════════"
echo ""
echo -e "${GREEN}Passed:${NC}   $PASSED"
echo -e "${YELLOW}Warnings:${NC} $WARNINGS"
echo -e "${RED}Failed:${NC}   $FAILED"
echo ""

TOTAL=$((PASSED + WARNINGS + FAILED))
SCORE=$((PASSED * 100 / TOTAL))

echo -e "Score: ${SCORE}%"
echo ""

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}✓ All critical tests passed!${NC}"
    echo -e "${GREEN}Ready for submission!${NC}"
elif [ $FAILED -le 2 ]; then
    echo -e "${YELLOW}⚠ Minor issues detected${NC}"
    echo "Review failed tests above and fix before submission"
else
    echo -e "${RED}✗ Multiple issues detected${NC}"
    echo "Please fix failed tests before submission"
fi

echo ""
echo "Detailed requirements checklist: See artifact above"
echo "Next steps:"
echo "  1. Fix any failed tests"
echo "  2. Review warnings"
echo "  3. Generate final documentation"
echo "  4. Run: git status && git add . && git commit"