import sys
sys.path.insert(0, '/app')

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import pandas as pd
import numpy as np
import joblib
import json
from typing import Dict, List, Optional
from datetime import datetime
import uvicorn

app = FastAPI(title='DDoS Detection API', version='1.0.0')

# Global model storage
MODELS = {}

class NetworkEvent(BaseModel):
    timestamp: str
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str
    packet_size: Optional[int] = None
    response_time_ms: Optional[float] = None
    bytes_sent: Optional[int] = None
    bytes_received: Optional[int] = None
    packets_sent: Optional[int] = None
    packets_received: Optional[int] = None
    ttl: Optional[int] = 64
    flags: Optional[str] = ''
    service: Optional[str] = 'UNKNOWN'
    country: Optional[str] = 'UNKNOWN'

class DetectionResponse(BaseModel):
    timestamp: str
    source_ip: str
    is_attack: bool
    confidence: float
    model_predictions: Dict[str, bool]
    attack_probability: float

@app.on_event('startup')
async def load_models():
    '''Load trained models on startup'''
    try:
        MODELS['rf'] = joblib.load('/app/models/random_forest_20251001_164248.pkl')
        MODELS['if'] = joblib.load('/app/models/isolation_forest_20251001_164248.pkl')
        MODELS['scaler'] = joblib.load('/app/models/isolation_forest_scaler_20251001_164248.pkl')
        MODELS['fe'] = joblib.load('/app/models/feature_engineer_20251001_164248.pkl')
        
        with open('/app/models/ensemble_config_20251001_165219.json', 'r') as f:
            MODELS['ensemble_config'] = json.load(f)
        
        print('Models loaded successfully')
    except Exception as e:
        print(f'Error loading models: {e}')
        raise

def prepare_features(event: NetworkEvent) -> pd.DataFrame:
    '''Convert event to feature DataFrame'''
    df = pd.DataFrame([event.dict()])
    df_engineered = MODELS['fe'].engineer_features(df)
    
    # Get feature columns matching training
    rf_features = MODELS['rf'].feature_names_in_
    exclude = ['label', 'timestamp', 'attack_type', 'source_ip', 'dest_ip', 'dest_port', 'session_id']
    feature_cols = [c for c in df_engineered.columns if c not in exclude and 
                   df_engineered[c].dtype in [np.float64, np.int64, np.float32, np.int32]]
    
    X = df_engineered[feature_cols].fillna(0).replace([np.inf, -np.inf], 0)
    
    # Align with training features
    for col in set(rf_features) - set(X.columns):
        X[col] = 0
    X = X[rf_features]
    
    return X

@app.post('/detect', response_model=DetectionResponse)
async def detect_ddos(event: NetworkEvent):
    '''Detect if network event is a DDoS attack'''
    try:
        # Prepare features
        X = prepare_features(event)
        
        # Random Forest prediction
        rf_pred = MODELS['rf'].predict(X)[0]
        rf_proba = MODELS['rf'].predict_proba(X)[0, 1]
        
        # Isolation Forest prediction
        X_scaled = MODELS['scaler'].transform(X)
        if_pred = MODELS['if'].predict(X_scaled)[0]
        if_pred = 1 if if_pred == -1 else 0
        
        # Ensemble: attack if either model detects
        ensemble_pred = bool(rf_pred or if_pred)
        ensemble_proba = (rf_proba + if_pred) / 2.0
        
        return DetectionResponse(
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            is_attack=ensemble_pred,
            confidence=float(ensemble_proba),
            model_predictions={
                'random_forest': bool(rf_pred),
                'isolation_forest': bool(if_pred),
                'ensemble': ensemble_pred
            },
            attack_probability=float(ensemble_proba)
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f'Detection failed: {str(e)}')

@app.post('/detect/batch', response_model=List[DetectionResponse])
async def detect_batch(events: List[NetworkEvent]):
    '''Detect DDoS attacks in batch'''
    results = []
    for event in events:
        result = await detect_ddos(event)
        results.append(result)
    return results

@app.get('/health')
async def health_check():
    '''Health check endpoint'''
    return {
        'status': 'healthy',
        'models_loaded': len(MODELS) > 0,
        'timestamp': datetime.now().isoformat()
    }

@app.get('/stats')
async def get_stats():
    '''Get model statistics'''
    if 'ensemble_config' not in MODELS:
        raise HTTPException(status_code=503, detail='Models not loaded')
    
    return {
        'ensemble_metrics': MODELS['ensemble_config']['test_metrics'],
        'model_paths': MODELS['ensemble_config']['models']
    }

if __name__ == '__main__':
    uvicorn.run(app, host='0.0.0.0', port=8000)