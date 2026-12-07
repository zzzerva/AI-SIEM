#!/usr/bin/env python3
"""
AI-SIEM System Test Script
"""
import os
import sys
import json
import time
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from utils.config_loader import config
from utils.logger import get_logger
from ml.anomaly_detector import AnomalyDetector
from processors.data_processor import DataProcessor

logger = get_logger("system_test")

def test_configuration():
    """Test configuration loading"""
    print("🔧 Testing Configuration...")
    try:
        # Test config loading
        test_config = config.get('log_collection.windows_events.enabled', False)
        print(f"✅ Configuration loaded successfully: Windows events enabled = {test_config}")
        return True
    except Exception as e:
        print(f"❌ Configuration test failed: {e}")
        return False

def test_log_collection():
    """Test log collection"""
    print("\n📊 Testing Log Collection...")
    try:
        logs_dir = "data/logs"
        if os.path.exists(logs_dir):
            log_files = [f for f in os.listdir(logs_dir) if f.endswith('.json')]
            total_logs = 0
            
            for log_file in log_files:
                filepath = os.path.join(logs_dir, log_file)
                with open(filepath, 'r', encoding='utf-8') as f:
                    logs = json.load(f)
                    if isinstance(logs, list):
                        total_logs += len(logs)
                    else:
                        total_logs += 1
            
            print(f"✅ Log collection working: {total_logs} logs found in {len(log_files)} files")
            return True
        else:
            print("❌ Logs directory not found")
            return False
    except Exception as e:
        print(f"❌ Log collection test failed: {e}")
        return False

def test_data_processing():
    """Test data processing"""
    print("\n⚙️ Testing Data Processing...")
    try:
        processor = DataProcessor()
        
        # Load some sample logs
        logs_dir = "data/logs"
        sample_logs = []
        
        if os.path.exists(logs_dir):
            for filename in os.listdir(logs_dir):
                if filename.endswith('.json') and 'processed' not in filename:
                    filepath = os.path.join(logs_dir, filename)
                    with open(filepath, 'r', encoding='utf-8') as f:
                        logs = json.load(f)
                        if isinstance(logs, list):
                            sample_logs.extend(logs[:5])  # Take first 5 logs from each file
                        else:
                            sample_logs.append(logs)
                        break  # Just test with one file
        
        if sample_logs:
            result = processor.process_logs(sample_logs)
            print(f"✅ Data processing working: {result['total_logs']} logs processed")
            return True
        else:
            print("❌ No sample logs available for processing")
            return False
    except Exception as e:
        print(f"❌ Data processing test failed: {e}")
        return False

def test_anomaly_detection():
    """Test anomaly detection"""
    print("\n🤖 Testing Anomaly Detection...")
    try:
        detector = AnomalyDetector()
        
        # Load sample logs for testing
        logs_dir = "data/logs"
        sample_logs = []
        
        if os.path.exists(logs_dir):
            for filename in os.listdir(logs_dir):
                if filename.endswith('.json') and 'processed' not in filename:
                    filepath = os.path.join(logs_dir, filename)
                    with open(filepath, 'r', encoding='utf-8') as f:
                        logs = json.load(f)
                        if isinstance(logs, list):
                            sample_logs.extend(logs[:10])  # Take first 10 logs
                        else:
                            sample_logs.append(logs)
                        break
        
        if sample_logs:
            # Train models if not already trained
            if not detector.is_initialized:
                print("Training models with sample data...")
                detector.train_models(sample_logs)
            
            # Test anomaly detection
            results = detector.detect_anomalies(sample_logs)
            
            total_anomalies = len(results.get('anomalies', []))
            print(f"✅ Anomaly detection working: {total_anomalies} anomalies detected")
            
            # Show model performance
            for model_name, summary in results.get('summary', {}).items():
                print(f"   - {model_name}: {summary['anomalies_detected']} anomalies")
            
            return True
        else:
            print("❌ No sample logs available for anomaly detection")
            return False
    except Exception as e:
        print(f"❌ Anomaly detection test failed: {e}")
        return False

def test_web_interface():
    """Test web interface availability"""
    print("\n🌐 Testing Web Interface...")
    try:
        import streamlit
        print("✅ Streamlit is available")
        
        # Check if web interface file exists
        if os.path.exists("web/main.py"):
            print("✅ Web interface file exists")
            return True
        else:
            print("❌ Web interface file not found")
            return False
    except ImportError:
        print("❌ Streamlit not available")
        return False

def generate_test_report():
    """Generate a comprehensive test report"""
    print("🛡️ AI-SIEM System Test Report")
    print("=" * 50)
    print(f"Test Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Python Version: {sys.version}")
    print()
    
    tests = [
        ("Configuration", test_configuration),
        ("Log Collection", test_log_collection),
        ("Data Processing", test_data_processing),
        ("Anomaly Detection", test_anomaly_detection),
        ("Web Interface", test_web_interface)
    ]
    
    results = {}
    for test_name, test_func in tests:
        try:
            results[test_name] = test_func()
        except Exception as e:
            print(f"❌ {test_name} test failed with exception: {e}")
            results[test_name] = False
    
    print("\n" + "=" * 50)
    print("📋 Test Summary:")
    print("=" * 50)
    
    passed = 0
    total = len(tests)
    
    for test_name, result in results.items():
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{test_name:20} {status}")
        if result:
            passed += 1
    
    print(f"\nOverall Result: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! System is ready to use.")
    else:
        print("⚠️ Some tests failed. Please check the issues above.")
    
    return results

def main():
    """Main test function"""
    try:
        results = generate_test_report()
        
        # Save test results
        test_results = {
            'timestamp': datetime.now().isoformat(),
            'python_version': sys.version,
            'results': results,
            'summary': {
                'total_tests': len(results),
                'passed_tests': sum(results.values()),
                'failed_tests': len(results) - sum(results.values())
            }
        }
        
        with open('test_results.json', 'w', encoding='utf-8') as f:
            json.dump(test_results, f, indent=2, default=str, ensure_ascii=False)
        
        print(f"\n📄 Test results saved to test_results.json")
        
    except Exception as e:
        print(f"❌ Test execution failed: {e}")
        logger.error(f"Test execution failed: {e}")

if __name__ == "__main__":
    main() 