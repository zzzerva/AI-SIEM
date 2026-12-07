"""
Configuration loader utility for AI-SIEM
"""
import os
import yaml
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

class ConfigLoader:
    """Configuration loader for AI-SIEM system"""
    
    def __init__(self, config_path: str = "config/config.yaml"):
        self.config_path = config_path
        self.config = None
        self.load_config()
    
    def load_config(self) -> Dict[str, Any]:
        """Load configuration from YAML file"""
        try:
            if not os.path.exists(self.config_path):
                logger.warning(f"Config file not found: {self.config_path}")
                return self._get_default_config()
            
            with open(self.config_path, 'r', encoding='utf-8') as file:
                self.config = yaml.safe_load(file)
                logger.info(f"Configuration loaded from {self.config_path}")
                return self.config
                
        except Exception as e:
            logger.error(f"Error loading configuration: {e}")
            return self._get_default_config()
    
    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key"""
        if self.config is None:
            self.load_config()
        
        keys = key.split('.')
        value = self.config
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value
    
    def set(self, key: str, value: Any) -> None:
        """Set configuration value by key"""
        if self.config is None:
            self.load_config()
        
        keys = key.split('.')
        config = self.config
        
        for k in keys[:-1]:
            if k not in config:
                config[k] = {}
            config = config[k]
        
        config[keys[-1]] = value
    
    def save_config(self) -> None:
        """Save configuration to file"""
        try:
            os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
            with open(self.config_path, 'w', encoding='utf-8') as file:
                yaml.dump(self.config, file, default_flow_style=False, allow_unicode=True)
            logger.info(f"Configuration saved to {self.config_path}")
        except Exception as e:
            logger.error(f"Error saving configuration: {e}")
    
    def _get_default_config(self) -> Dict[str, Any]:
        """Get default configuration"""
        return {
            'log_collection': {
                'windows_events': {
                    'enabled': True,
                    'sources': ['Security', 'System', 'Application'],
                    'interval': 5,
                    'max_events': 1000
                }
            },
            'data_processing': {
                'storage': {
                    'format': 'json',
                    'path': 'data/logs/',
                    'compression': True
                }
            },
            'ml': {
                'models': {
                    'isolation_forest': {
                        'enabled': True,
                        'contamination': 0.1
                    }
                }
            },
            'web': {
                'streamlit': {
                    'host': 'localhost',
                    'port': 8501
                }
            }
        }

# Global config instance
config = ConfigLoader() 