#!/usr/bin/env python3
"""
AI-SIEM Main Startup Script
"""
import os #dosya işlemleri için os modülü
import sys #path işlemleri için sys modülü
import time #zamanlama işlemleri için time modülü
import subprocess #başka py dosyalarını ayrı çalıştırmak için subprocess modülü
from datetime import datetime #procces logları için timestamp eklemek için datetime modülü

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from utils.config_loader import config
from utils.logger import get_logger

logger = get_logger("siem_startup")

class SIEMSystem:
    """Main SIEM system orchestrator"""
    
    def __init__(self):
        self.config = config
        self.processes = {}
        self.running = False
        self.process_logs_dir = os.path.join("data", "process_logs")
        os.makedirs(self.process_logs_dir, exist_ok=True)
        # Keep file handles alive to avoid GC closing them
        self._proc_stdout_files = {}
        self._proc_stderr_files = {}

    def _start_process(self, name: str, cmd: list) -> None:
        """Start a subprocess and persist its stdout/stderr to rotating files."""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            stdout_path = os.path.join(self.process_logs_dir, f"{name}_{timestamp}.out.log")
            stderr_path = os.path.join(self.process_logs_dir, f"{name}_{timestamp}.err.log")

            stdout_file = open(stdout_path, "a", encoding="utf-8", buffering=1)
            stderr_file = open(stderr_path, "a", encoding="utf-8", buffering=1)

            # Persist file handles so they don't get GC'd
            self._proc_stdout_files[name] = stdout_file
            self._proc_stderr_files[name] = stderr_file

            process = subprocess.Popen(
                cmd,
                stdout=stdout_file,
                stderr=stderr_file,
                env={**os.environ, "TF_CPP_MIN_LOG_LEVEL": "3"},
            )
            self.processes[name] = process
            logger.info(f"Started {name} (PID={process.pid})")
        except Exception as e:
            logger.error(f"Error starting {name}: {e}")
    
    def start_log_collector(self):
        """Start Windows log collector"""
        logger.info("Starting Windows log collector...")
        cmd = [sys.executable, "collectors/windows_log_collector.py"]
        self._start_process('log_collector', cmd)
    
    def start_web_interface(self):
        """Start Streamlit web interface"""
        logger.info("Starting web interface...")
        cmd = [sys.executable, "-m", "streamlit", "run", "web/main.py", "--server.port", "8501"]
        self._start_process('web_interface', cmd)
    
    def start_anomaly_detection(self):
        """Start anomaly detection process"""
        logger.info("Starting anomaly detection...")
        cmd = [sys.executable, "ml/anomaly_detector.py"]
        self._start_process('anomaly_detection', cmd)
    
    def start_system(self):
        """Start the complete SIEM system"""
        logger.info("🚀 Starting AI-SIEM System...")
        
        # Create necessary directories
        os.makedirs("data/logs", exist_ok=True)
        os.makedirs("data/training", exist_ok=True)
        os.makedirs("ml/models", exist_ok=True)
        
        # Start components
        self.start_log_collector()
        time.sleep(2)  # Wait for log collector to initialize
        
        self.start_anomaly_detection()
        time.sleep(2)  # Wait for anomaly detection to initialize
        
        self.start_web_interface()
        
        self.running = True
        logger.info("✅ AI-SIEM System started successfully!")
        logger.info("🌐 Web interface available at: http://localhost:8501")
        
        # Monitor processes
        self._monitor_processes()
    
    def _monitor_processes(self):
        """Monitor running processes"""
        while self.running:
            try:
                for name, process in self.processes.items():
                    if process.poll() is not None:
                        logger.warning(f"Process {name} has stopped")
                        # Restart process if needed
                        if name == 'log_collector':
                            self.start_log_collector()
                        elif name == 'web_interface':
                            self.start_web_interface()
                        elif name == 'anomaly_detection':
                            self.start_anomaly_detection()
                
                time.sleep(10)  # Check every 10 seconds
                
            except KeyboardInterrupt:
                logger.info("Received shutdown signal...")
                self.stop_system()
                break
            except Exception as e:
                logger.error(f"Error in process monitoring: {e}")
    
    def stop_system(self):
        """Stop the SIEM system"""
        logger.info("🛑 Stopping AI-SIEM System...")
        
        self.running = False
        
        # Stop all processes
        for name, process in self.processes.items():
            try:
                process.terminate()
                process.wait(timeout=5)
                logger.info(f"Stopped {name}")
            except subprocess.TimeoutExpired:
                process.kill()
                logger.warning(f"Force killed {name}")
            except Exception as e:
                logger.error(f"Error stopping {name}: {e}")
        # Close any open stdout/stderr files
        for name, f in list(self._proc_stdout_files.items()):
            try:
                f.close()
            except Exception:
                pass
        for name, f in list(self._proc_stderr_files.items()):
            try:
                f.close()
            except Exception:
                pass
        
        logger.info("✅ AI-SIEM System stopped")

def main():
    """Main function"""
    print("🛡️ AI-SIEM Security Information and Event Management System")
    print("=" * 60)
    
    siem = SIEMSystem()
    
    try:
        siem.start_system()
    except KeyboardInterrupt:
        print("\n🛑 Shutdown requested by user")
        siem.stop_system()
    except Exception as e:
        logger.error(f"System error: {e}")
        siem.stop_system()

if __name__ == "__main__":
    main() 