#!/bin/bash
###############################################################################
# Quick Start: ML Integration for DDoS Detection
# This script helps you test and deploy ML-integrated streaming pipelines
###############################################################################

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Helper functions
print_header() {
    echo -e "\n${BLUE}===================================================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}===================================================================${NC}\n"
}

print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

print_info() {
    echo -e "${BLUE}ℹ $1${NC}"
}

# Check if models exist
check_models() {
    print_header "STEP 1: Checking for Trained Models"
    
    if [ ! -d "models" ]; then
        print_error "Models directory not found!"
        echo "Please run model training first:"
        echo "  python src/ml/model_training.py --data network_traffic.csv"
        exit 1
    fi
    
    RF_COUNT=$(find models/ -name "random_forest_*.pkl" 2>/dev/null | wc -l)
    IF_COUNT=$(find models/ -name "isolation_forest_*.pkl" 2>/dev/null | wc -l)
    
    if [ $RF_COUNT -eq 0 ] || [ $IF_COUNT -eq 0 ]; then
        print_error "Required models not found!"
        echo "Expected files:"
        echo "  - models/random_forest_*.pkl"
        echo "  - models/isolation_forest_*.pkl"
        echo ""
        echo "Train models with:"
        echo "  python src/ml/model_training.py --data network_traffic.csv"
        exit 1
    fi
    
    print_success "Found Random Forest models: $RF_COUNT"
    print_success "Found Isolation Forest models: $IF_COUNT"
    
    # List models
    echo ""
    print_info "Available models:"
    ls -lh models/*.pkl | tail -n 10
}

# Test ML wrapper
test_ml_wrapper() {
    print_header "STEP 2: Testing ML Model Wrapper"
    
    print_info "Running quick test..."
    python src/ml/ml_model_wrapper.py
    
    if [ $? -eq 0 ]; then
        print_success "ML wrapper test passed!"
    else
        print_error "ML wrapper test failed!"
        exit 1
    fi
}

# Run integration tests
run_integration_tests() {
    print_header "STEP 3: Running Integration Tests"
    
    read -p "Run full test suite? (y/n) [default: y]: " RUN_FULL
    RUN_FULL=${RUN_FULL:-y}
    
    if [ "$RUN_FULL" = "y" ]; then
        print_info "Running full test suite (this may take 2-3 minutes)..."
        python src/ml/test_ml_integration.py --test all
    else
        print_info "Running quick tests..."
        python src/ml/test_ml_integration.py --test quick
    fi
    
    if [ $? -eq 0 ]; then
        print_success "All tests passed!"
    else
        print_error "Tests failed! Check output above for details."
        exit 1
    fi
}

# Check database for hardcoded values
check_database() {
    print_header "STEP 4: Checking Database for Hardcoded Values"
    
    print_info "Querying recent alerts..."
    
    docker exec -it postgres psql -U ddos_app -d ddos -c "
        SELECT 
            attack_type,
            severity,
            COUNT(*) as count,
            ROUND(AVG(confidence)::numeric, 3) as avg_conf,
            ROUND(MIN(confidence)::numeric, 3) as min_conf,
            ROUND(MAX(confidence)::numeric, 3) as max_conf,
            ROUND(STDDEV(confidence)::numeric, 3) as std_conf
        FROM ddos.alerts
        WHERE timestamp > NOW() - INTERVAL '10 minutes'
        GROUP BY attack_type, severity
        ORDER BY count DESC;
    " 2>/dev/null
    
    if [ $? -ne 0 ]; then
        print_warning "Could not connect to database (may not be running yet)"
    fi
}

# Deploy ML-integrated pipelines
deploy_ml_pipelines() {
    print_header "STEP 5: Deploying ML-Integrated Pipelines"
    
    echo "This will stop old streaming jobs and start ML-integrated versions."
    read -p "Proceed with deployment? (y/n) [default: n]: " DEPLOY
    DEPLOY=${DEPLOY:-n}
    
    if [ "$DEPLOY" != "y" ]; then
        print_info "Skipping deployment. To deploy manually:"
        echo ""
        echo "  # Stop old services"
        echo "  docker-compose stop spark-streaming flink-streaming"
        echo ""
        echo "  # Start ML-integrated services"
        echo "  docker-compose up -d spark-streaming-ml flink-streaming-ml"
        echo ""
        echo "  # Monitor logs"
        echo "  docker-compose logs -f spark-streaming-ml"
        return
    fi
    
    print_info "Stopping old streaming services..."
    docker-compose stop spark-streaming flink-streaming 2>/dev/null || true
    
    print_info "Starting ML-integrated services..."
    docker-compose up -d spark-streaming-ml flink-streaming-ml
    
    if [ $? -eq 0 ]; then
        print_success "ML-integrated pipelines deployed!"
        echo ""
        print_info "Monitor with:"
        echo "  docker-compose logs -f spark-streaming-ml"
        echo "  docker-compose logs -f flink-streaming-ml"
    else
        print_error "Deployment failed! Check docker-compose.yml"
    fi
}

# Generate performance report
generate_report() {
    print_header "STEP 6: Performance Report"
    
    print_info "Checking system status..."
    
    # Check if services are running
    echo ""
    echo "Running Services:"
    docker-compose ps | grep -E "(spark|flink|kafka|postgres)" || echo "No services running"
    
    echo ""
    print_info "Recent detection statistics:"
    
    docker exec -it postgres psql -U ddos_app -d ddos -c "
        SELECT 
            COUNT(*) as total_events,
            SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) as attacks,
            ROUND(100.0 * SUM(CASE WHEN is_attack THEN 1 ELSE 0 END) / COUNT(*), 2) as attack_rate
        FROM ddos.network_events
        WHERE timestamp > NOW() - INTERVAL '10 minutes';
    " 2>/dev/null || print_warning "Database not accessible"
    
    echo ""
    print_info "Top attack types (last 10 minutes):"
    
    docker exec -it postgres psql -U ddos_app -d ddos -c "
        SELECT 
            attack_type,
            COUNT(*) as count,
            ROUND(AVG(confidence), 3) as avg_confidence
        FROM ddos.alerts
        WHERE timestamp > NOW() - INTERVAL '10 minutes'
        GROUP BY attack_type
        ORDER BY count DESC
        LIMIT 5;
    " 2>/dev/null || print_warning "Database not accessible"
}

# Print summary
print_summary() {
    print_header "SUMMARY"
    
    echo "✓ ML Integration Ready!"
    echo ""
    echo "What changed:"
    echo "  • Removed ALL hardcoded confidence scores"
    echo "  • Integrated Random Forest classifier"
    echo "  • Integrated Isolation Forest anomaly detector"
    echo "  • Real-time feature extraction"
    echo "  • Ensemble predictions (0.7 RF + 0.3 IF)"
    echo ""
    echo "Key Files Created:"
    echo "  • src/ml/ml_model_wrapper.py          - ML detector wrapper"
    echo "  • src/streaming/spark_streaming_ml.py - Spark with ML"
    echo "  • src/streaming/flink_streaming_ml.py - Flink with ML"
    echo "  • src/ml/test_ml_integration.py       - Test suite"
    echo ""
    echo "Next Steps:"
    echo "  1. Deploy pipelines:     ./quickstart_ml_integration.sh --deploy"
    echo "  2. Monitor performance:  docker-compose logs -f spark-streaming-ml"
    echo "  3. Check predictions:    See DEPLOYMENT_ML_INTEGRATION.md"
    echo "  4. Add visualization:    (Next phase - Grafana)"
    echo ""
    echo "Troubleshooting:"
    echo "  • If tests fail: Check models/ directory has .pkl files"
    echo "  • If hardcoded values: Verify using new scripts (*_ml.py)"
    echo "  • Performance issues: See optimization section in deployment guide"
    echo ""
    print_success "ML integration complete! 🎉"
}

# Main execution
main() {
    clear
    
    print_header "ML INTEGRATION QUICK START"
    print_info "This script will guide you through ML integration setup"
    
    # Parse arguments
    SKIP_TESTS=false
    DEPLOY_NOW=false
    
    while [[ $# -gt 0 ]]; do
        case $1 in
            --skip-tests)
                SKIP_TESTS=true
                shift
                ;;
            --deploy)
                DEPLOY_NOW=true
                shift
                ;;
            --help)
                echo "Usage: $0 [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --skip-tests    Skip integration tests (faster)"
                echo "  --deploy        Automatically deploy pipelines"
                echo "  --help          Show this help message"
                echo ""
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                echo "Use --help for usage information"
                exit 1
                ;;
        esac
    done
    
    # Run steps
    check_models
    test_ml_wrapper
    
    if [ "$SKIP_TESTS" = false ]; then
        run_integration_tests
    else
        print_warning "Skipping integration tests (--skip-tests flag)"
    fi
    
    check_database
    
    if [ "$DEPLOY_NOW" = true ]; then
        DEPLOY="y"
        deploy_ml_pipelines
    else
        deploy_ml_pipelines
    fi
    
    generate_report
    print_summary
}

# Run main
main "$@"