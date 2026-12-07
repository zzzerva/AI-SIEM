#!/usr/bin/env python3
"""
AI-SIEM Demo Script
"""
import os
import sys
import json
import time
import random
from datetime import datetime, timedelta

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from utils.config_loader import config
from utils.logger import get_logger
from ml.anomaly_detector import AnomalyDetector
from processors.data_processor import DataProcessor

logger = get_logger("demo")

def generate_demo_logs():
    """Generate demo log data for testing"""
    print("🎭 Generating demo log data...")
    
    demo_logs = []
    
    # Generate normal logs
    for i in range(50):
        log = {
            'time_generated': (datetime.now() - timedelta(minutes=i)).isoformat(),
            'source': random.choice(['Security', 'System', 'Application']),
            'event_id': random.choice([1000, 1001, 1002, 1003, 1004]),
            'event_type': random.choice([1, 2, 3, 4]),
            'computer_name': 'DEMO-PC',
            'user_sid': f'S-1-5-21-{random.randint(100000000, 999999999)}',
            'message': f'Normal operation log entry {i}',
            'log_source': random.choice(['Security', 'System', 'Application']),
            'collected_at': datetime.now().isoformat()
        }
        demo_logs.append(log)
    
    # Generate some anomalous logs
    anomalous_events = [
        {'event_id': 4625, 'message': 'Failed login attempt from suspicious IP'},
        {'event_id': 4672, 'message': 'Privilege escalation detected'},
        {'event_id': 4688, 'message': 'New process created with unusual parameters'},
        {'event_id': 4719, 'message': 'System audit policy changed'},
        {'event_id': 4964, 'message': 'Special privileges assigned to new logon'}
    ]
    
    for i, event in enumerate(anomalous_events):
        log = {
            'time_generated': (datetime.now() - timedelta(minutes=i*5)).isoformat(),
            'source': 'Security',
            'event_id': event['event_id'],
            'event_type': 8,  # Security event
            'computer_name': 'DEMO-PC',
            'user_sid': f'S-1-5-21-{random.randint(100000000, 999999999)}',
            'message': event['message'],
            'log_source': 'Security',
            'collected_at': datetime.now().isoformat()
        }
        demo_logs.append(log)
    
    # Save demo logs
    os.makedirs('data/logs', exist_ok=True)
    demo_file = f'data/logs/demo_logs_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
    
    with open(demo_file, 'w', encoding='utf-8') as f:
        json.dump(demo_logs, f, indent=2, default=str, ensure_ascii=False)
    
    print(f"✅ Generated {len(demo_logs)} demo logs saved to {demo_file}")
    return demo_logs

def run_demo():
    """Run the complete SIEM demo"""
    print("🛡️ AI-SIEM Demo")
    print("=" * 50)
    print(f"Demo started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    # Step 1: Generate demo data
    demo_logs = generate_demo_logs()
    
    # Step 2: Process logs
    print("\n⚙️ Processing logs...")
    processor = DataProcessor()
    processed_result = processor.process_logs(demo_logs)
    print(f"✅ Processed {processed_result['total_logs']} logs")
    
    # Step 3: Train anomaly detection models
    print("\n🤖 Training anomaly detection models...")
    detector = AnomalyDetector()
    detector.train_models(demo_logs)
    print("✅ Models trained successfully")
    
    # Step 4: Run anomaly detection
    print("\n🔍 Running anomaly detection...")
    results = detector.detect_anomalies(demo_logs)
    
    # Step 5: Display results
    print("\n📊 Demo Results:")
    print("-" * 30)
    
    total_logs = len(demo_logs)
    total_anomalies = len(results.get('anomalies', []))
    
    print(f"Total Logs Analyzed: {total_logs}")
    print(f"Anomalies Detected: {total_anomalies}")
    print(f"Anomaly Rate: {(total_anomalies/total_logs)*100:.2f}%")
    
    # Show model performance
    print("\n🤖 Model Performance:")
    for model_name, summary in results.get('summary', {}).items():
        print(f"  - {model_name}: {summary['anomalies_detected']} anomalies detected")
    
    # Show some detected anomalies
    if results.get('anomalies'):
        print("\n🚨 Sample Anomalies Detected:")
        for i, anomaly in enumerate(results['anomalies'][:3]):  # Show first 3
            log_data = anomaly['log_data']
            print(f"  {i+1}. Event ID: {log_data.get('event_id')} - {log_data.get('message', 'No message')}")
            print(f"     Model: {anomaly['model']} | Score: {anomaly['score']:.3f}")
    
    # Step 6: Save results
    results_file = f'data/demo_results_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
    os.makedirs(os.path.dirname(results_file), exist_ok=True)
    
    demo_results = {
        'demo_info': {
            'timestamp': datetime.now().isoformat(),
            'total_logs': total_logs,
            'total_anomalies': total_anomalies,
            'anomaly_rate': (total_anomalies/total_logs)*100
        },
        'anomaly_results': results,
        'processed_logs': processed_result
    }
    
    with open(results_file, 'w', encoding='utf-8') as f:
        json.dump(demo_results, f, indent=2, default=str, ensure_ascii=False)
    
    print(f"\n📄 Demo results saved to {results_file}")
    
    # Step 7: System status
    print("\n📈 System Status:")
    print("-" * 30)
    
    # Check log files
    logs_dir = "data/logs"
    if os.path.exists(logs_dir):
        log_files = [f for f in os.listdir(logs_dir) if f.endswith('.json')]
        print(f"Log files: {len(log_files)}")
    
    # Check model files
    models_dir = "ml/models"
    if os.path.exists(models_dir):
        model_files = [f for f in os.listdir(models_dir) if f.endswith(('.pkl', '.h5'))]
        print(f"Model files: {len(model_files)}")
    
    print("\n🎉 Demo completed successfully!")
    print("\n🌐 To view the web interface, run:")
    print("   streamlit run web/main.py")
    print("\n🚀 To start the full system, run:")
    print("   python start_siem.py")

def main():
    """Main demo function"""
    try:
        run_demo()
    except KeyboardInterrupt:
        print("\n🛑 Demo interrupted by user")
    except Exception as e:
        print(f"❌ Demo failed: {e}")
        logger.error(f"Demo failed: {e}")

if __name__ == "__main__":
    main() 