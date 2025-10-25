#!/bin/bash
# Quick Test - Run this first to validate everything works

set -e

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "🔍 Quick Validation Test"
echo "========================"

# 1. Check if network_traffic.csv exists
if [ ! -f "network_traffic.csv" ]; then
    echo -e "${RED}✗ network_traffic.csv not found!${NC}"
    echo "Run: python generate_ddos_dataset.py"
    exit 1
else
    SIZE=$(du -h network_traffic.csv | cut -f1)
    echo -e "${GREEN}✓ network_traffic.csv found ($SIZE)${NC}"
fi

# 2. Check Docker is running
if ! docker info > /dev/null 2>&1; then
    echo -e "${RED}✗ Docker is not running${NC}"
    exit 1
else
    echo -e "${GREEN}✓ Docker is running${NC}"
fi

# 3. Check required directories exist
for dir in src/streaming src/ml src/batch models data reports grafana; do
    if [ ! -d "$dir" ]; then
        echo -e "${YELLOW}⚠ Creating missing directory: $dir${NC}"
        mkdir -p "$dir"
    fi
done
echo -e "${GREEN}✓ Directory structure OK${NC}"

# 4. Check critical Python files exist
CRITICAL_FILES=(
    "src/streaming/kafka_producer.py"
    "src/streaming/spark_streaming.py"
    "src/streaming/flink_streaming.py"
    "src/ml/model_training.py"
    "src/batch/batch_processor.py"
)

for file in "${CRITICAL_FILES[@]}"; do
    if [ ! -f "$file" ]; then
        echo -e "${RED}✗ Missing critical file: $file${NC}"
        exit 1
    fi
done
echo -e "${GREEN}✓ All critical Python files found${NC}"

# 5. Check if models exist (if not, need to train)
if ls models/random_forest_*.pkl 1> /dev/null 2>&1; then
    echo -e "${GREEN}✓ ML models found${NC}"
else
    echo -e "${YELLOW}⚠ No ML models found - will need to train${NC}"
fi

# 6. Try to start services (dry run check)
echo ""
echo "Validating docker-compose.yml..."
if docker compose config > /dev/null 2>&1; then
    echo -e "${GREEN}✓ docker-compose.yml is valid${NC}"
else
    echo -e "${RED}✗ docker-compose.yml has errors${NC}"
    exit 1
fi

echo ""
echo "================================"
echo -e "${GREEN}✓ All pre-flight checks passed!${NC}"
echo ""
echo "Next steps:"
echo "  1. Start system:    ./start.sh"
echo "  2. Run tests:       ./test_requirements.sh"
echo "  3. Generate docs:   Create README.md"