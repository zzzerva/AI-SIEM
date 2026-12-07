"""
Windows Event Log Collector for AI-SIEM
"""
import win32evtlog
import win32evtlogutil
import win32con
import win32security
import json
import time
import os
import sys
from datetime import datetime
from typing import List, Dict, Any, Optional
import threading
import queue

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config_loader import config
from utils.logger import get_logger

logger = get_logger("windows_log_collector")

class WindowsEventLogCollector:
    """Windows Event Log Collector"""
    
    def __init__(self):
        self.config = config
        self.running = False
        self.log_queue = queue.Queue()
        # Track last processed record number per source to avoid re-reading
        self.last_event_ids = {}
        self.handles = {}
        
        # Initialize event log handles
        self._init_event_log_handles()
    
    def _init_event_log_handles(self):
        """Initialize event log handles for different sources"""
        sources = self.config.get('log_collection.windows_events.sources', ['Security', 'System', 'Application'])
        
        for source in sources:
            try:
                handle = win32evtlog.OpenEventLog(None, source)
                self.handles[source] = handle
                logger.info(f"Initialized event log handle for {source}")
            except Exception as e:
                logger.error(f"Failed to initialize event log handle for {source}: {e}")
    # Security loglarını okumak için yönetici yetkisi gerekir. 
    # Uygulama admin olarak çalışmazsa hata alınır.
    # Zaten şu an sahte loglarla ilendiği için sorun yok(bunu düzeltmek istiyorum)
    def _get_event_data(self, event_record) -> Dict[str, Any]:
        """Extract data from event record"""
        try:
            # Get basic event information
            event_data = {
                'source': event_record.SourceName,
                'event_id': event_record.EventID,
                'event_type': event_record.EventType,
                'time_generated': datetime.fromtimestamp(event_record.TimeGenerated),
                'time_written': datetime.fromtimestamp(event_record.TimeWritten),
                'computer_name': event_record.ComputerName,
                'user_sid': event_record.UserSid,
                'data': event_record.Data,
                'strings': event_record.StringInserts,
                'category': event_record.EventCategory,
                'reserved': event_record.Reserved,
                'reserved_flags': event_record.ReservedFlags,
                'closing_record_number': event_record.ClosingRecordNumber,
                'qualifiers': event_record.Qualifiers,
                'record_number': event_record.RecordNumber
            }
            
            # Get event message
            try:
                message = win32evtlogutil.SafeFormatMessage(event_record, event_record.SourceName)
                event_data['message'] = message
            except:
                event_data['message'] = "Message not available"
            
            # Get event properties
            try:
                properties = win32evtlogutil.GetEventLogRecordCustomProperties(event_record)
                event_data['properties'] = properties
            except:
                event_data['properties'] = {}
            
            return event_data
            
        except Exception as e:
            logger.error(f"Error extracting event data: {e}")
            return {}
    
    def _read_events(self, source: str, max_events: int = 1000) -> List[Dict[str, Any]]:
        """Read events from a specific source"""
        events = []
        
        if source not in self.handles:
            logger.error(f"No handle found for source: {source}")
            return events
        
        handle = self.handles[source]
        
        try:
            # Read newest first; stop when we reach the last seen record
            # Eventler sondan başa okunuyor. Böylece yeni eklenenler en başta olur. 
            # Eğer daha önce gördüğümüz bir record number'a gelirse dururuz.
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events_read = 0
            last_seen = self.last_event_ids.get(source, 0)
            reached_known = False # daha önce okunan kayda ulaşıldı mı
            
            while events_read < max_events:
                try:
                    events_raw = win32evtlog.ReadEventLog(handle, flags, 0)
                    
                    if not events_raw:
                        break
                    
                    for event_record in events_raw:
                        event_data = self._get_event_data(event_record)
                        
                        if event_data:
                            # Add source information
                            event_data['log_source'] = source
                            event_data['collected_at'] = datetime.now().isoformat()
                            
                            record_no = event_data.get('record_number') or 0
                            # duplicate kontrolü
                            if record_no <= last_seen:
                                reached_known = True
                                break

                            events.append(event_data)
                            events_read += 1
                            
                            if events_read >= max_events:
                                break
                
                except Exception as e:
                    logger.error(f"Error reading events from {source}: {e}")
                    break
                
                if reached_known:
                    break
            
            # Update last seen record number
            if events:
                self.last_event_ids[source] = max(e.get('record_number', 0) for e in events)
            logger.info(f"Read {len(events)} events from {source}")
            
        except Exception as e:
            logger.error(f"Error reading events from {source}: {e}")
        
        return events
    
    def collect_events(self) -> List[Dict[str, Any]]:
        """Collect events from all configured sources"""
        all_events = []
        sources = self.config.get('log_collection.windows_events.sources', ['Security', 'System', 'Application'])
        max_events = self.config.get('log_collection.windows_events.max_events', 1000)
        
        for source in sources:
            try:
                events = self._read_events(source, max_events)
                all_events.extend(events)
            except Exception as e:
                logger.error(f"Error collecting events from {source}: {e}")
        
        logger.info(f"Collected {len(all_events)} total events")
        return all_events
    
    def _save_events(self, events: List[Dict[str, Any]]) -> None:
        """Save events to file"""
        if not events:
            return
        
        storage_path = self.config.get('data_processing.storage.path', 'data/logs/')
        os.makedirs(storage_path, exist_ok=True)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{storage_path}windows_events_{timestamp}.json"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(events, f, indent=2, default=str, ensure_ascii=False)
            
            logger.info(f"Saved {len(events)} events to {filename}")
            
        except Exception as e:
            logger.error(f"Error saving events to file: {e}")
    
    def _process_events(self, events: List[Dict[str, Any]]) -> None:
        """Process collected events"""
        # Add events to queue for real-time processing
        for event in events:
            self.log_queue.put(event)
        
        # Save events to file
        self._save_events(events)
    
    def start_collection(self) -> None:
        """Start continuous event collection"""
        self.running = True
        interval = self.config.get('log_collection.windows_events.interval', 5)
        
        logger.info(f"Starting Windows event log collection with {interval}s interval")
        
        while self.running:
            try:
                events = self.collect_events()
                if events:
                    self._process_events(events)
                
                time.sleep(interval)
                
            except KeyboardInterrupt:
                logger.info("Collection stopped by user")
                break
            except Exception as e:
                logger.error(f"Error in collection loop: {e}")
                time.sleep(interval)
    
    def stop_collection(self) -> None:
        """Stop event collection"""
        self.running = False
        logger.info("Stopping Windows event log collection")
        
        # Close handles
        for source, handle in self.handles.items():
            try:
                win32evtlog.CloseEventLog(handle)
                logger.info(f"Closed event log handle for {source}")
            except Exception as e:
                logger.error(f"Error closing handle for {source}: {e}")
    
    def get_queue(self) -> queue.Queue:
        """Get the event queue for real-time processing"""
        return self.log_queue

class FirewallLogCollector:
    """Windows Firewall Log Collector"""
    
    def __init__(self):
        self.config = config
        self.running = False
    
    def collect_firewall_logs(self) -> List[Dict[str, Any]]:
        """Collect Windows Firewall logs"""
        logs = []
        
        try:
            # This is a simplified implementation
            # In a real scenario, you would parse the actual firewall log files
            # or use Windows Filtering Platform (WFP) APIs
            
            # For now, we'll create synthetic firewall logs
            logs = self._generate_synthetic_firewall_logs()
            
        except Exception as e:
            logger.error(f"Error collecting firewall logs: {e}")
        
        return logs
    
    def _generate_synthetic_firewall_logs(self) -> List[Dict[str, Any]]:
        """Generate synthetic firewall logs for testing"""
        import random
        
        logs = []
        actions = ['ALLOW', 'BLOCK', 'DROP']
        protocols = ['TCP', 'UDP', 'ICMP']
        
        for i in range(random.randint(5, 20)):
            action = random.choice(actions)
            protocol = random.choice(protocols)
            src_ip = f"192.168.1.{random.randint(1, 254)}"
            dst_ip = f"10.0.0.{random.randint(1, 254)}"
            src_port = random.randint(1024, 65535)
            dst_port = random.randint(1, 65535)
            direction = random.choice(['IN', 'OUT'])

            # Map firewall action to common Windows Filtering Platform Event IDs
            # 5156: Permitted connection, 5157: Blocked connection
            event_id_mapped = 5156 if action == 'ALLOW' else 5157

            human_message = (
                f"{action} {protocol} {direction} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
            )

            now_iso = datetime.now().isoformat()

            log = {
                'timestamp': now_iso,
                'time_generated': now_iso,  # normalize for UI/processing
                'action': action,
                'protocol': protocol,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'direction': direction,
                'log_source': 'Windows Firewall',
                'event_id': event_id_mapped,
                'event_type': 0,
                'message': human_message,
                'collected_at': now_iso
            }
            logs.append(log)
        
        return logs

def main():
    """Main function for Windows log collection"""
    logger.info("Starting AI-SIEM Windows Log Collector")
    
    # Initialize collectors
    event_collector = WindowsEventLogCollector()
    firewall_collector = FirewallLogCollector()
    
    try:
        # Start event log collection in a separate thread
        event_thread = threading.Thread(target=event_collector.start_collection)
        event_thread.daemon = True
        event_thread.start()
        
        # Main loop for firewall logs
        firewall_interval = config.get('log_collection.firewall_logs.interval', 10)
        
        while True:
            try:
                # Collect firewall logs
                firewall_logs = firewall_collector.collect_firewall_logs()
                if firewall_logs:
                    # Save firewall logs
                    storage_path = config.get('data_processing.storage.path', 'data/logs/')
                    os.makedirs(storage_path, exist_ok=True)
                    
                    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                    filename = f"{storage_path}firewall_logs_{timestamp}.json"
                    
                    with open(filename, 'w', encoding='utf-8') as f:
                        json.dump(firewall_logs, f, indent=2, default=str, ensure_ascii=False)
                    
                    logger.info(f"Saved {len(firewall_logs)} firewall logs to {filename}")
                
                time.sleep(firewall_interval)
                
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Error in main loop: {e}")
                time.sleep(firewall_interval)
    
    except KeyboardInterrupt:
        logger.info("Stopping AI-SIEM Windows Log Collector")
    finally:
        event_collector.stop_collection()

if __name__ == "__main__":
    main() 