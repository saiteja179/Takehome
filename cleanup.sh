#!/bin/bash

echo "🧹 Cleaning up DDoS Detection Project..."

# ============================================
# 1. DELETE: Testing/Optimization Tools from ml/
# ============================================
echo "Removing testing tools from src/ml/..."
rm -f src/ml/compare_detection_methods.py
rm -f src/ml/optimize_streaming_performance.py
rm -f src/ml/test_ml_integration.py  # Will move to tests/

# ============================================
# 2. MOVE: Test files to tests/ folder
# ============================================
echo "Organizing test files..."
mkdir -p tests
# test_ml_integration.py is already shown deleted above, but if you want to keep it:
# mv src/ml/test_ml_integration.py tests/ 2>/dev/null || true

# ============================================
# 3. CLEAN: Old Models (keep only latest date)
# ============================================
echo "Cleaning old model files..."

# Find the most recent model date
LATEST_DATE=$(ls models/*.pkl 2>/dev/null | grep -oE '[0-9]{8}_[0-9]{6}' | sort -u | tail -1)

if [ ! -z "$LATEST_DATE" ]; then
    echo "Keeping models from: $LATEST_DATE"
    
    # Remove all models NOT from latest date
    find models/ -name "*.pkl" ! -name "*${LATEST_DATE}*" -delete
    find models/ -name "*.json" ! -name "*${LATEST_DATE}*" -delete
    
    echo "✓ Kept only latest models"
else
    echo "⚠ No models found (you may need to train models)"
fi

# ============================================
# 4. CLEAN: Old Reports (keep only 2 most recent)
# ============================================
echo "Cleaning old batch reports..."

# Keep only 2 most recent report folders
REPORT_COUNT=$(ls -d reports/batch_report_* 2>/dev/null | wc -l)

if [ $REPORT_COUNT -gt 2 ]; then
    ls -dt reports/batch_report_* | tail -n +3 | xargs rm -rf
    echo "✓ Kept 2 most recent reports"
fi

# ============================================
# 5. DELETE: Generated Data Files
# ============================================
echo "Removing generated data files..."

# These can be regenerated, so safe to delete
rm -rf data/engineered/
rm -rf data/ml/features_*.csv
rm -rf data/ml/features_*.parquet
rm -f data/cleaned.csv
rm -f data/quality_report.json

# Keep features_meta.json (small, useful)
echo "✓ Removed regenerable data files"

# ============================================
# 6. MOVE: Documentation files
# ============================================
echo "Organizing documentation..."
mkdir -p docs

# Move docs if they're at root
mv API_DOCUMENTATION.md docs/ 2>/dev/null || true
mv quickstart_ml_integration.sh docs/ 2>/dev/null || true

# ============================================
# 7. DELETE: Redundant startup scripts
# ============================================
echo "Removing redundant scripts..."
rm -f start_pipeline.sh
rm -f start_flink_pipeline.sh
rm -f start_api.sh
rm -f fix_spark.py

# Keep only demo.sh (will rename it)
if [ -f demo.sh ]; then
    mv demo.sh start_all.sh
    echo "✓ Renamed demo.sh → start_all.sh"
fi

# ============================================
# 8. DELETE: Generated/Temp Files
# ============================================
echo "Removing generated files..."
rm -f api.log
rm -f "=1.4.0"
rm -f requirements-ml.txt

# Remove Python cache
find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find . -type f -name "*.pyc" -delete 2>/dev/null || true

# ============================================
# 9. CREATE: .gitignore
# ============================================
echo "Creating .gitignore..."
cat > .gitignore << 'EOF'
# Python
__pycache__/
*.py[cod]
*$py.class
*.pyc
.Python

# Data files (too large)
*.csv
!network_traffic.csv
data/engineered/
data/ml/features_*.csv
data/ml/features_*.parquet
data/cleaned.csv

# Models (too large, except config)
models/*.pkl
!models/ensemble_config_*.json

# Generated reports (keep structure, not content)
reports/batch_report_*/
!reports/.gitkeep

# Logs
*.log
logs/

# Docker volumes
pgdata/
redis_data/
kafka_data/
zk_data/
zk_logs/
grafana_data/
flink_checkpoints/
flink_state/

# IDE
.vscode/
.idea/
*.swp
*.swo

# OS
.DS_Store
Thumbs.db

# Temp
/tmp/
*.tmp
EOF

# ============================================
# 10. CREATE: reports/.gitkeep
# ============================================
mkdir -p reports
touch reports/.gitkeep

# ============================================
# SUMMARY
# ============================================
echo ""
echo "✅ Cleanup Complete!"
echo ""
echo "📊 Summary:"
echo "  ✓ Removed testing/optimization tools"
echo "  ✓ Cleaned old models (kept latest only)"
echo "  ✓ Cleaned old reports (kept 2 most recent)"
echo "  ✓ Removed generated data files"
echo "  ✓ Removed redundant scripts"
echo "  ✓ Created .gitignore"
echo ""
echo "📁 Final Structure:"
find . -maxdepth 1 -type f -name "*.sh" -o -name "*.yml" -o -name "*.md" | sort
echo ""
echo "Next steps:"
echo "  1. Review changes: git status"
echo "  2. Test startup: ./start_all.sh"
echo "  3. Commit clean structure"