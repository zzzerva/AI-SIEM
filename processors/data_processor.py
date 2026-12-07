"""
Data Processing Module for AI-SIEM
"""
import json
import os
import sys
from datetime import datetime
from typing import List, Dict, Any, Optional
import pandas as pd
import numpy as np

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config_loader import config
from utils.logger import get_logger

logger = get_logger("data_processor")

class DataProcessor:
    """Main data processor for SIEM logs"""
    
    def __init__(self):
        self.config = config
        self.storage_path = self.config.get('data_processing.storage.path', 'data/logs/')
        os.makedirs(self.storage_path, exist_ok=True)
    
    def process_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Process and enrich log data"""
        if not logs:
            return {}
        
        processed_logs = []
        
        for log in logs:
            processed_log = self._enrich_log(log)
            processed_logs.append(processed_log)
        
        # Save processed logs
        self._save_processed_logs(processed_logs)
        
        return {
            'total_logs': len(processed_logs),
            'processed_at': datetime.now().isoformat(),
            'logs': processed_logs
        }
    
    def _enrich_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich log with additional metadata"""
        enriched_log = log.copy()
        
        # Add processing metadata
        enriched_log['processed_at'] = datetime.now().isoformat()
        enriched_log['log_id'] = self._generate_log_id(log)
        
        # Add severity level
        enriched_log['severity'] = self._determine_severity(log)
        
        # Add category
        enriched_log['category'] = self._categorize_log(log)
        
        return enriched_log
    
    def _generate_log_id(self, log: Dict[str, Any]) -> str:
        """Generate unique log ID"""
        timestamp = log.get('time_generated', log.get('collected_at', ''))
        source = log.get('log_source', 'unknown')
        event_id = log.get('event_id', '0')
        
        return f"{source}_{event_id}_{hash(timestamp)}"
    
    def _determine_severity(self, log: Dict[str, Any]) -> str:
        """Determine log severity level"""
        message = str(log.get('message', '')).lower()
        event_id = log.get('event_id', 0)
        
        # High severity keywords
        high_severity = ['error', 'failed', 'failure', 'critical', 'emergency']
        if any(keyword in message for keyword in high_severity):
            return 'HIGH'
        
        # Medium severity keywords
        medium_severity = ['warning', 'warn', 'caution', 'attention']
        if any(keyword in message for keyword in medium_severity):
            return 'MEDIUM'
        
        # Check event IDs for security events
        security_events = [4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4702, 4703, 4719, 4732, 4738, 4740, 4756, 4767, 4771, 4776, 4778, 4779, 4964]
        if event_id in security_events:
            return 'HIGH'
        
        return 'LOW'
    
    def _categorize_log(self, log: Dict[str, Any]) -> str:
        """Categorize log by type"""
        source = log.get('log_source', '').lower()
        event_id = log.get('event_id', 0)
        
        if 'security' in source:
            return 'SECURITY'
        elif 'system' in source:
            return 'SYSTEM'
        elif 'application' in source:
            return 'APPLICATION'
        elif 'firewall' in source:
            return 'NETWORK'
        else:
            return 'OTHER'
    
    def _save_processed_logs(self, logs: List[Dict[str, Any]]) -> None:
        """Save processed logs to storage"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{self.storage_path}processed_logs_{timestamp}.json"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(logs, f, indent=2, default=str, ensure_ascii=False)
            
            logger.info(f"Saved {len(logs)} processed logs to {filename}")
            
        except Exception as e:
            logger.error(f"Error saving processed logs: {e}")

def main():
    """Main function for data processing"""
    logger.info("Starting AI-SIEM Data Processor")
    
    processor = DataProcessor()
    
    # Load and process logs
    logs_dir = "data/logs"
    if os.path.exists(logs_dir):
        all_logs = []
        
        for filename in os.listdir(logs_dir):
            if filename.endswith('.json') and 'processed' not in filename:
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
            logger.info(f"Processing {len(all_logs)} logs...")
            result = processor.process_logs(all_logs)
            logger.info(f"Data processing completed: {result['total_logs']} logs processed")
        else:
            logger.warning("No logs found for processing")
    else:
        logger.warning("Logs directory not found")

if __name__ == "__main__":
    main() 