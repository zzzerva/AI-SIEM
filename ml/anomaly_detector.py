"""
Anomaly Detection Models for AI-SIEM
"""
import numpy as np
import pandas as pd
import json
import os
import sys
import pickle
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
import warnings

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config_loader import config
from utils.logger import get_logger

warnings.filterwarnings('ignore')
logger = get_logger("anomaly_detector")

class LogPreprocessor:
    """Preprocess log data for anomaly detection"""
    
    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_columns = []
        self.categorical_columns = []
        self.numerical_columns = []
    
    def extract_features(self, logs: List[Dict[str, Any]]) -> pd.DataFrame:
        """Extract features from log data"""
        if not logs:
            return pd.DataFrame()
        
        # Convert to DataFrame
        df = pd.DataFrame(logs)
        
        # Extract basic features
        features = []
        
        for log in logs:
            feature_vector = {}
            
            # Time-based features
            if 'time_generated' in log:
                timestamp = pd.to_datetime(log['time_generated'])
                feature_vector.update({
                    'hour': timestamp.hour,
                    'day_of_week': timestamp.dayofweek,
                    'day_of_month': timestamp.day,
                    'month': timestamp.month,
                    'is_weekend': 1 if timestamp.dayofweek >= 5 else 0,
                    'is_business_hour': 1 if 9 <= timestamp.hour <= 17 else 0
                })
            
            # Event-based features
            feature_vector.update({
                'event_id': log.get('event_id', 0),
                'event_type': log.get('event_type', 0),
                'category': log.get('category', 0)
            })
            
            # Source-based features
            if 'source' in log:
                feature_vector['source_hash'] = hash(log['source']) % 1000
            
            # Message-based features
            if 'message' in log:
                message = str(log['message'])
                feature_vector.update({
                    'message_length': len(message),
                    'has_error': 1 if 'error' in message.lower() else 0,
                    'has_failed': 1 if 'failed' in message.lower() else 0,
                    'has_success': 1 if 'success' in message.lower() else 0,
                    'has_warning': 1 if 'warning' in message.lower() else 0
                })
            
            # User-based features
            if 'user_sid' in log:
                feature_vector['user_sid_hash'] = hash(str(log['user_sid'])) % 1000
            
            # Computer-based features
            if 'computer_name' in log:
                feature_vector['computer_hash'] = hash(log['computer_name']) % 1000
            
            features.append(feature_vector)
        
        return pd.DataFrame(features)
    
    def preprocess(self, df: pd.DataFrame) -> np.ndarray:
        """Preprocess features for model training"""
        if df.empty:
            return np.array([])
        
        # Handle missing values
        df = df.fillna(0)
        
        # Separate numerical and categorical columns
        self.numerical_columns = df.select_dtypes(include=[np.number]).columns.tolist()
        self.categorical_columns = df.select_dtypes(include=['object']).columns.tolist()
        
        # Encode categorical variables
        for col in self.categorical_columns:
            if col not in self.label_encoders:
                self.label_encoders[col] = LabelEncoder()
                df[col] = self.label_encoders[col].fit_transform(df[col].astype(str))
            else:
                # Handle new categories
                df[col] = df[col].astype(str)
                df[col] = df[col].map(lambda x: x if x in self.label_encoders[col].classes_ else 'unknown')
                df[col] = self.label_encoders[col].transform(df[col])
        
        # Scale numerical features
        if self.numerical_columns:
            df[self.numerical_columns] = self.scaler.fit_transform(df[self.numerical_columns])
        
        return df.values
    
    def save_preprocessor(self, filepath: str) -> None:
        """Save preprocessor state"""
        preprocessor_state = {
            'scaler': self.scaler,
            'label_encoders': self.label_encoders,
            'numerical_columns': self.numerical_columns,
            'categorical_columns': self.categorical_columns
        }
        
        with open(filepath, 'wb') as f:
            pickle.dump(preprocessor_state, f)
    
    def load_preprocessor(self, filepath: str) -> None:
        """Load preprocessor state"""
        with open(filepath, 'rb') as f:
            preprocessor_state = pickle.load(f)
        
        self.scaler = preprocessor_state['scaler']
        self.label_encoders = preprocessor_state['label_encoders']
        self.numerical_columns = preprocessor_state['numerical_columns']
        self.categorical_columns = preprocessor_state['categorical_columns']

class IsolationForestDetector:
    """Isolation Forest for anomaly detection"""
    
    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        self.model = IsolationForest(
            contamination=contamination,
            random_state=random_state,
            n_estimators=100
        )
        self.is_trained = False
    
    def train(self, X: np.ndarray) -> None:
        """Train the model"""
        if len(X) == 0:
            logger.warning("No data provided for training")
            return
        
        self.model.fit(X)
        self.is_trained = True
        logger.info("Isolation Forest model trained successfully")
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies"""
        if not self.is_trained:
            logger.error("Model not trained")
            return np.array([])
        
        # Isolation Forest returns -1 for anomalies, 1 for normal
        predictions = self.model.predict(X)
        # Convert to 1 for anomalies, 0 for normal
        return (predictions == -1).astype(int)
    
    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores"""
        if not self.is_trained:
            return np.array([])
        
        return self.model.decision_function(X)
    
    def save_model(self, filepath: str) -> None:
        """Save model to file"""
        with open(filepath, 'wb') as f:
            pickle.dump(self.model, f)
    
    def load_model(self, filepath: str) -> None:
        """Load model from file"""
        with open(filepath, 'rb') as f:
            self.model = pickle.load(f)
        self.is_trained = True

class OneClassSVMDetector:
    """One-Class SVM for anomaly detection"""
    
    def __init__(self, kernel: str = 'rbf', nu: float = 0.1):
        self.model = OneClassSVM(kernel=kernel, nu=nu)
        self.is_trained = False
    
    def train(self, X: np.ndarray) -> None:
        """Train the model"""
        if len(X) == 0:
            logger.warning("No data provided for training")
            return
        
        self.model.fit(X)
        self.is_trained = True
        logger.info("One-Class SVM model trained successfully")
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies"""
        if not self.is_trained:
            logger.error("Model not trained")
            return np.array([])
        
        # One-Class SVM returns -1 for anomalies, 1 for normal
        predictions = self.model.predict(X)
        # Convert to 1 for anomalies, 0 for normal
        return (predictions == -1).astype(int)
    
    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores"""
        if not self.is_trained:
            return np.array([])
        
        return self.model.decision_function(X)
    
    def save_model(self, filepath: str) -> None:
        """Save model to file"""
        with open(filepath, 'wb') as f:
            pickle.dump(self.model, f)
    
    def load_model(self, filepath: str) -> None:
        """Load model from file"""
        with open(filepath, 'rb') as f:
            self.model = pickle.load(f)
        self.is_trained = True

class AutoencoderDetector:
    """Autoencoder for anomaly detection"""
    
    def __init__(self, input_dim: int, layers: List[int] = None):
        self.input_dim = input_dim
        self.layers = layers or [64, 32, 16, 32, 64]
        self.model = None
        self.threshold = None
        self.is_trained = False
    
    def build_model(self) -> None:
        """Build autoencoder model"""
        # Encoder
        encoder_input = keras.Input(shape=(self.input_dim,))
        x = encoder_input
        
        for units in self.layers[:len(self.layers)//2]:
            x = layers.Dense(units, activation='relu')(x)
        
        # Decoder
        for units in self.layers[len(self.layers)//2:]:
            x = layers.Dense(units, activation='relu')(x)
        
        decoder_output = layers.Dense(self.input_dim, activation='sigmoid')(x)
        
        self.model = keras.Model(encoder_input, decoder_output)
        self.model.compile(optimizer='adam', loss='mse')
    
    def train(self, X: np.ndarray, epochs: int = 50, batch_size: int = 32) -> None:
        """Train the model"""
        if len(X) == 0:
            logger.warning("No data provided for training")
            return
        
        if self.model is None:
            self.build_model()
        
        # Train the model
        self.model.fit(X, X, epochs=epochs, batch_size=batch_size, verbose=0)
        
        # Calculate reconstruction error threshold
        reconstructed = self.model.predict(X)
        mse = np.mean(np.square(X - reconstructed), axis=1)
        self.threshold = np.percentile(mse, 95)  # 95th percentile as threshold
        
        self.is_trained = True
        logger.info("Autoencoder model trained successfully")
    
    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies"""
        if not self.is_trained:
            logger.error("Model not trained")
            return np.array([])
        
        reconstructed = self.model.predict(X)
        mse = np.mean(np.square(X - reconstructed), axis=1)
        return (mse > self.threshold).astype(int)
    
    def predict_scores(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores (reconstruction error)"""
        if not self.is_trained:
            return np.array([])
        
        reconstructed = self.model.predict(X)
        return np.mean(np.square(X - reconstructed), axis=1)
    
    def save_model(self, filepath: str) -> None:
        """Save model to file"""
        if self.model:
            self.model.save(filepath)
        
        # Save threshold separately
        threshold_file = filepath.replace('.h5', '_threshold.pkl')
        with open(threshold_file, 'wb') as f:
            pickle.dump(self.threshold, f)
    
    def load_model(self, filepath: str) -> None:
        """Load model from file"""
        self.model = keras.models.load_model(filepath)
        
        # Load threshold
        threshold_file = filepath.replace('.h5', '_threshold.pkl')
        with open(threshold_file, 'rb') as f:
            self.threshold = pickle.load(f)
        
        self.is_trained = True

class AnomalyDetector:
    """Main anomaly detection orchestrator"""
    
    def __init__(self):
        self.config = config
        self.preprocessor = LogPreprocessor()
        self.models = {}
        self.is_initialized = False
        
        # Initialize models based on configuration
        self._init_models()
    
    def _init_models(self) -> None:
        """Initialize anomaly detection models"""
        ml_config = self.config.get('ml.models', {})
        
        # Isolation Forest
        if ml_config.get('isolation_forest.enabled', True):
            contamination = ml_config.get('isolation_forest.contamination', 0.1)
            random_state = ml_config.get('isolation_forest.random_state', 42)
            self.models['isolation_forest'] = IsolationForestDetector(
                contamination=contamination,
                random_state=random_state
            )
        
        # One-Class SVM
        if ml_config.get('one_class_svm.enabled', True):
            kernel = ml_config.get('one_class_svm.kernel', 'rbf')
            nu = ml_config.get('one_class_svm.nu', 0.1)
            self.models['one_class_svm'] = OneClassSVMDetector(kernel=kernel, nu=nu)
        
        # Autoencoder
        if ml_config.get('autoencoder.enabled', True):
            layers = ml_config.get('autoencoder.layers', [64, 32, 16, 32, 64])
            self.models['autoencoder'] = AutoencoderDetector(input_dim=1, layers=layers)
    
    def train_models(self, logs: List[Dict[str, Any]]) -> None:
        """Train all models with log data"""
        if not logs:
            logger.warning("No logs provided for training")
            return
        
        # Extract and preprocess features
        df = self.preprocessor.extract_features(logs)
        if df.empty:
            logger.warning("No features extracted from logs")
            return
        
        X = self.preprocessor.preprocess(df)
        if len(X) == 0:
            logger.warning("No preprocessed data available")
            return
        
        # Train each model
        for name, model in self.models.items():
            try:
                logger.info(f"Training {name} model...")
                
                if name == 'autoencoder':
                    epochs = self.config.get('ml.models.autoencoder.epochs', 50)
                    batch_size = self.config.get('ml.models.autoencoder.batch_size', 32)
                    model.train(X, epochs=epochs, batch_size=batch_size)
                else:
                    model.train(X)
                
                # Save model
                self._save_model(name, model)
                
            except Exception as e:
                logger.error(f"Error training {name} model: {e}")
        
        # Save preprocessor
        self._save_preprocessor()
        
        self.is_initialized = True
        logger.info("All models trained successfully")
    
    def detect_anomalies(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Detect anomalies in log data"""
        if not self.is_initialized:
            logger.error("Models not trained. Please train models first.")
            return {}
        
        if not logs:
            return {}
        
        # Extract and preprocess features
        df = self.preprocessor.extract_features(logs)
        if df.empty:
            return {}
        
        X = self.preprocessor.preprocess(df)
        if len(X) == 0:
            return {}
        
        results = {
            'anomalies': [],
            'scores': {},
            'summary': {}
        }
        
        # Get predictions from each model
        for name, model in self.models.items():
            try:
                predictions = model.predict(X)
                scores = model.predict_scores(X)
                
                results['scores'][name] = scores.tolist()
                
                # Find anomalies
                anomaly_indices = np.where(predictions == 1)[0]
                for idx in anomaly_indices:
                    anomaly = {
                        'log_index': int(idx),
                        'log_data': logs[idx],
                        'model': name,
                        'score': float(scores[idx]),
                        'detected_at': datetime.now().isoformat()
                    }
                    results['anomalies'].append(anomaly)
                
                # Summary statistics
                results['summary'][name] = {
                    'total_predictions': len(predictions),
                    'anomalies_detected': int(np.sum(predictions)),
                    'anomaly_rate': float(np.mean(predictions)),
                    'mean_score': float(np.mean(scores)),
                    'std_score': float(np.std(scores))
                }
                
            except Exception as e:
                logger.error(f"Error detecting anomalies with {name}: {e}")
        
        return results
    
    def _save_model(self, name: str, model) -> None:
        """Save individual model"""
        models_dir = "ml/models"
        os.makedirs(models_dir, exist_ok=True)
        
        filepath = os.path.join(models_dir, f"{name}.pkl")
        if name == 'autoencoder':
            filepath = os.path.join(models_dir, f"{name}.h5")
        
        model.save_model(filepath)
        logger.info(f"Saved {name} model to {filepath}")
    
    def _save_preprocessor(self) -> None:
        """Save preprocessor state"""
        models_dir = "ml/models"
        os.makedirs(models_dir, exist_ok=True)
        
        filepath = os.path.join(models_dir, "preprocessor.pkl")
        self.preprocessor.save_preprocessor(filepath)
        logger.info(f"Saved preprocessor to {filepath}")
    
    def load_models(self) -> None:
        """Load trained models"""
        models_dir = "ml/models"
        
        # Load preprocessor
        preprocessor_file = os.path.join(models_dir, "preprocessor.pkl")
        if os.path.exists(preprocessor_file):
            self.preprocessor.load_preprocessor(preprocessor_file)
            logger.info("Loaded preprocessor")
        
        # Load models
        for name in self.models.keys():
            if name == 'autoencoder':
                filepath = os.path.join(models_dir, f"{name}.h5")
            else:
                filepath = os.path.join(models_dir, f"{name}.pkl")
            
            if os.path.exists(filepath):
                self.models[name].load_model(filepath)
                logger.info(f"Loaded {name} model")
        
        self.is_initialized = True

def main():
    """Main function for anomaly detection"""
    logger.info("Starting AI-SIEM Anomaly Detection")
    
    detector = AnomalyDetector()
    
    # Try to load existing models
    try:
        detector.load_models()
        logger.info("Loaded existing models")
    except Exception as e:
        logger.warning(f"Could not load existing models: {e}")
    
    # Load sample logs for training/testing
    logs_dir = "data/logs"
    if os.path.exists(logs_dir):
        all_logs = []
        
        for filename in os.listdir(logs_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(logs_dir, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        logs = json.load(f)
                        if isinstance(logs, list):
                            all_logs.extend(logs)
                        else:
                            all_logs.append(logs)
                except Exception as e:
                    logger.error(f"Error loading {filepath}: {e}")
        
        if all_logs:
            # Train models if not already trained
            if not detector.is_initialized:
                logger.info("Training models with collected logs...")
                detector.train_models(all_logs)
            
            # Detect anomalies
            logger.info("Detecting anomalies...")
            results = detector.detect_anomalies(all_logs)
            
            # Save results
            results_file = "data/anomaly_results.json"
            os.makedirs(os.path.dirname(results_file), exist_ok=True)
            
            with open(results_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, default=str, ensure_ascii=False)
            
            logger.info(f"Anomaly detection completed. Results saved to {results_file}")
            
            # Print summary
            for model_name, summary in results.get('summary', {}).items():
                logger.info(f"{model_name}: {summary['anomalies_detected']} anomalies detected")
        else:
            logger.warning("No logs found for training/testing")
    else:
        logger.warning("Logs directory not found")

if __name__ == "__main__":
    main() 