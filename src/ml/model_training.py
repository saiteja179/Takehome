import os
import yaml 
import sys
import json
from datetime import datetime as dt
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV, StratifiedKFold
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest, RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import OneClassSVM
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_recall_curve, f1_score, accuracy_score
)
from sklearn.utils.class_weight import compute_class_weight
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from imblearn.pipeline import Pipeline as ImbPipeline
import xgboost as xgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Optional, Tuple
from datetime import datetime
import logging
import warnings

# Add src to path for imports
sys.path.append(os.path.join(os.path.dirname(__file__), '..', '..'))
from src.ml.feature_engineering import FeatureEngineer

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def _json_default(o):
    """JSON serializer for objects not serializable by default json code"""
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (dt,)):
        return o.isoformat()
    if isinstance(o, (pd.Timestamp,)):
        return o.isoformat()
    if isinstance(o, np.ndarray):
        return o.tolist()
    return str(o)

class DDoSModelTrainer:
    """Train and evaluate models for DDoS detection"""
    
    def __init__(self, model_dir: str = "models/", config_path: Optional[str] = None):
        """Initialize model trainer"""
        
        self.model_dir = model_dir
        os.makedirs(model_dir, exist_ok=True)
        
        self.models = {}
        self.scalers = {}
        self.results = {}
        self.feature_engineer = FeatureEngineer(config_path)
        
        # Load configuration
        self.config = self._load_config(config_path)
        
        logger.info("Model Trainer initialized")

    def _get_default_config(self) -> dict:
        """Get default training configuration"""
        return {
            "test_size": 0.2,
            "validation_size": 0.2,
            "random_state": 42,
            "time_split": False,
            "timestamp_col": "timestamp",
            "ml": {
                "models": {
                    "isolation_forest": {
                        "enabled": True,
                        "params": {
                            "n_estimators": 100,
                            "contamination": 0.1,
                            "random_state": 42
                        }
                    },
                    "random_forest": {
                        "enabled": True,
                        "params": {
                            "n_estimators": 100,
                            "max_depth": 20,
                            "random_state": 42,
                            "n_jobs": -1
                        }
                    },
                    "xgboost": {
                        "enabled": True,
                        "params": {
                            "n_estimators": 100,
                            "max_depth": 6,
                            "learning_rate": 0.1,
                            "random_state": 42
                        }
                    }
                },
                "training": {
                    "handle_imbalance": False,
                    "cross_validation_folds": 5
                }
            }
        }
    
    def _deep_merge(self, base: dict, override: dict) -> dict:
        """Deep-merge dicts: values in override take precedence."""
        out = dict(base)
        for k, v in (override or {}).items():
            if k in out and isinstance(out[k], dict) and isinstance(v, dict):
                out[k] = self._deep_merge(out[k], v)
            else:
                out[k] = v
        return out

    def _load_config(self, config_path: Optional[str]) -> dict:
        defaults = self._get_default_config()
        if not config_path or not os.path.exists(config_path):
            return defaults

        _, ext = os.path.splitext(config_path.lower())
        try:
            with open(config_path, "r") as f:
                if ext in (".yml", ".yaml"):
                    loaded = yaml.safe_load(f) or {}
                elif ext == ".json":
                    loaded = json.load(f)
                else:
                    try:
                        loaded = yaml.safe_load(f) or {}
                    except Exception:
                        f.seek(0)
                        loaded = json.load(f)
        except Exception as e:
            logger.warning(f"Failed to parse config ({config_path}): {e}; using defaults.")
            return defaults

        return self._deep_merge(defaults, loaded)

    def load_and_prepare_data(self, data_path: str) -> Tuple[pd.DataFrame, pd.Series]:
        """Load and prepare data for training"""
        logger.info(f"Loading data from {data_path}...")
        
        # Load data
        df = pd.read_csv(data_path)
        logger.info(f"Loaded {len(df)} records")
        
        # Engineer features
        df = self.feature_engineer.engineer_features(df)
        
        # Separate features and target
        target_column = 'is_attack'
        if target_column not in df.columns:
            logger.error(f"Target column '{target_column}' not found")
            # Try to infer from attack_type
            if 'attack_type' in df.columns:
                df[target_column] = (df['attack_type'] != 'normal').astype(int)
            else:
                raise ValueError(f"Cannot find target column")
        
        # Select numeric features
        feature_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        if target_column in feature_cols:
            feature_cols.remove(target_column)
        
        X = df[feature_cols]
        y = df[target_column]
        
        # Handle missing values
        X = X.fillna(0)
        
        # Handle infinite values
        X = X.replace([np.inf, -np.inf], 0)
        
        logger.info(f"Prepared {X.shape[0]} samples with {X.shape[1]} features")
        logger.info(f"Class distribution: {y.value_counts().to_dict()}")
        
        return X, y
    
    def split_data(self, X: pd.DataFrame, y: pd.Series, timestamps: Optional[pd.Series]=None) -> Tuple:
        """Split data into train, validation, and test sets"""
        logger.info("Splitting data...")

        # Time-aware chronological split (optional)
        if self.config.get('time_split', False) and timestamps is not None:
            try:
                ts = pd.to_datetime(timestamps, errors="coerce", utc=True)
                order = np.argsort(ts.values.astype("datetime64[ns]"))
                X_ord, y_ord = X.iloc[order], y.iloc[order]

                n = len(X_ord)
                n_train = int(n * (1.0 - (self.config['validation_size'] + self.config['test_size'])))
                n_val = int(n * self.config['validation_size'])
                X_train, y_train = X_ord.iloc[:n_train], y_ord.iloc[:n_train]
                X_val, y_val = X_ord.iloc[n_train:n_train+n_val], y_ord.iloc[n_train:n_train+n_val]
                X_test, y_test = X_ord.iloc[n_train+n_val:], y_ord.iloc[n_train+n_val:]

                logger.info(f"[Time split] Train: {X_train.shape}, Val: {X_val.shape}, Test: {X_test.shape}")
                return X_train, X_val, X_test, y_train, y_val, y_test
            except Exception as e:
                logger.warning(f"Time-based split failed, falling back to stratified random: {e}")

        # First split: train+val and test
        X_temp, X_test, y_temp, y_test = train_test_split(
            X, y, 
            test_size=self.config['test_size'],
            random_state=self.config['random_state'],
            stratify=y if y.nunique() > 1 else None
        )
        
        # Second split: train and validation
        val_size_adjusted = self.config['validation_size'] / (1 - self.config['test_size'])
        X_train, X_val, y_train, y_val = train_test_split(
            X_temp, y_temp,
            test_size=val_size_adjusted,
            random_state=self.config['random_state'],
            stratify=y_temp if y_temp.nunique() > 1 else None
        )
        
        logger.info(f"Train set: {X_train.shape}")
        logger.info(f"Validation set: {X_val.shape}")
        logger.info(f"Test set: {X_test.shape}")
        
        return X_train, X_val, X_test, y_train, y_val, y_test
    
    def train_isolation_forest(self, X_train: pd.DataFrame, X_val: pd.DataFrame) -> dict:
        """Train Isolation Forest for anomaly detection"""
        logger.info("Training Isolation Forest...")
        
        # Scale features
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        
        # Train model
        params = self.config['ml']['models']['isolation_forest']['params']
        model = IsolationForest(**params)
        model.fit(X_train_scaled)
        
        # Evaluate
        train_scores = model.score_samples(X_train_scaled)
        val_scores = model.score_samples(X_val_scaled)
        
        # Store model and scaler
        self.models['isolation_forest'] = model
        self.scalers['isolation_forest'] = scaler
        
        results = {
            'train_anomaly_scores': {
                'mean': float(np.mean(train_scores)),
                'std': float(np.std(train_scores)),
                'min': float(np.min(train_scores)),
                'max': float(np.max(train_scores))
            },
            'val_anomaly_scores': {
                'mean': float(np.mean(val_scores)),
                'std': float(np.std(val_scores)),
                'min': float(np.min(val_scores)),
                'max': float(np.max(val_scores))
            }
        }
        
        logger.info(f"Isolation Forest trained. Val score mean: {results['val_anomaly_scores']['mean']:.4f}")
        
        return results
    
    def train_random_forest(self, X_train: pd.DataFrame, X_val: pd.DataFrame, 
                           y_train: pd.Series, y_val: pd.Series) -> dict:
        """Train Random Forest classifier"""
        logger.info("Training Random Forest...")
        
        # Handle class imbalance with class weights
        classes = np.unique(y_train)
        class_weights = compute_class_weight('balanced', classes=classes, y=y_train)
        class_weight_dict = dict(zip(classes, class_weights))
        
        # Train model
        params = self.config['ml']['models']['random_forest']['params'].copy()
        params['class_weight'] = class_weight_dict
        
        model = RandomForestClassifier(**params)
        model.fit(X_train, y_train)
        
        # Predictions
        y_train_pred = model.predict(X_train)
        y_val_pred = model.predict(X_val)
        y_val_proba = model.predict_proba(X_val)[:, 1] if len(classes) > 1 else model.predict_proba(X_val)[:, 0]
        
        # Evaluate
        results = {
            'train_accuracy': float(accuracy_score(y_train, y_train_pred)),
            'val_accuracy': float(accuracy_score(y_val, y_val_pred)),
            'val_f1': float(f1_score(y_val, y_val_pred, average='binary' if len(classes) == 2 else 'weighted')),
            'val_roc_auc': float(roc_auc_score(y_val, y_val_proba)) if len(classes) == 2 else 0.0,
            'classification_report': classification_report(y_val, y_val_pred, output_dict=True),
            'confusion_matrix': confusion_matrix(y_val, y_val_pred).tolist(),
            'feature_importance': dict(zip(X_train.columns, model.feature_importances_))
        }
        
        # Store model
        self.models['random_forest'] = model
        
        logger.info(f"Random Forest trained. Val accuracy: {results['val_accuracy']:.4f}, "
                   f"F1: {results['val_f1']:.4f}")
        
        return results
    
    def save_models(self):
        """Save all trained models and scalers"""
        logger.info("Saving models...")
        
        timestamp = dt.now().strftime("%Y%m%d_%H%M%S")
        
        # Save models
        for model_name, model in self.models.items():
            model_path = os.path.join(self.model_dir, f'{model_name}_{timestamp}.pkl')
            joblib.dump(model, model_path)
            logger.info(f"  Saved {model_name} to {model_path}")
        
        # Save scalers
        for scaler_name, scaler in self.scalers.items():
            scaler_path = os.path.join(self.model_dir, f'{scaler_name}_scaler_{timestamp}.pkl')
            joblib.dump(scaler, scaler_path)
            logger.info(f"  Saved {scaler_name} scaler to {scaler_path}")
        
        # Save feature engineer
        fe_path = os.path.join(self.model_dir, f'feature_engineer_{timestamp}.pkl')
        joblib.dump(self.feature_engineer, fe_path)
        logger.info(f"  Saved feature engineer to {fe_path}")
        
        # Save training results
        results_path = os.path.join(self.model_dir, f"training_results_{timestamp}.json")
        with open(results_path, "w") as f:
            json.dump(self.results, f, indent=2, default=_json_default)
        logger.info(f"  Saved training results to {results_path}")
    
    def train_all_models(self, data_path: str) -> dict:
        """Complete training pipeline for all models"""
        logger.info("Starting complete model training pipeline")
        
        start_time = datetime.now()
        
        try:
            # Load and prepare data
            X, y = self.load_and_prepare_data(data_path)
            
            # Split data (check if timestamp column exists)
            timestamps = None
#            # if 'timestamp' in pd.read_csv(data_path).columns:
#            #     timestamps = pd.read_csv(data_path)['timestamp']
#            
            X_train, X_val, X_test, y_train, y_val, y_test = self.split_data(X, y, timestamps)
            
            # Train models
            if self.config['ml']['models']['isolation_forest']['enabled']:
                self.results['isolation_forest'] = self.train_isolation_forest(X_train, X_val)
            
            if self.config['ml']['models']['random_forest']['enabled']:
                self.results['random_forest'] = self.train_random_forest(X_train, X_val, y_train, y_val)
            
            # Save models
            self.save_models()
            
            # Calculate training time
            training_time = (datetime.now() - start_time).total_seconds()
            
            # Summary
            summary = {
                'training_time_seconds': training_time,
                'models_trained': list(self.models.keys()),
                'data_shape': X.shape,
                'class_distribution': y.value_counts().to_dict()
            }
            
            logger.info("Model training completed successfully")
            logger.info(f"Training time: {training_time:.2f} seconds")
            logger.info(f"Models trained: {list(self.models.keys())}")
            
            return summary
            
        except Exception as e:
            logger.error(f"Training failed: {e}")
            raise


def main():
    """Main training script"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Train DDoS Detection Models')
    parser.add_argument('--data', default='network_traffic.csv', help='Path to training data')
    parser.add_argument('--config', help='Path to configuration file')
    parser.add_argument('--output', default='models/', help='Output directory for models')
    
    args = parser.parse_args()
    
    # Check if data file exists
    if not os.path.exists(args.data):
        logger.error(f"Data file not found: {args.data}")
        return
    
    # Initialize trainer
    trainer = DDoSModelTrainer(model_dir=args.output, config_path=args.config)
    
    # Train all models
    summary = trainer.train_all_models(args.data)
    
    # Print summary
    logger.info("Training Summary:")
    for key, value in summary.items():
        if key != 'class_distribution':
            logger.info(f"  {key}: {value}")
    
    logger.info("Training complete! Models saved to " + args.output)


if __name__ == "__main__":
    main()