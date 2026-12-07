"""
AI-SIEM Web Interface - Streamlit Dashboard
"""
import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import os
import sys
from datetime import datetime, timedelta
import time
from typing import List, Dict, Any, Optional

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config_loader import config
from utils.logger import get_logger
from ml.anomaly_detector import AnomalyDetector

logger = get_logger("web_interface")

# Page configuration
st.set_page_config(
    page_title="AI-SIEM Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .anomaly-alert {
        background-color: #ffebee;
        border: 1px solid #f44336;
        border-radius: 0.5rem;
        padding: 1rem;
        margin: 0.5rem 0;
        color: #000000 !important;
    }
    .success-alert {
        background-color: #e8f5e8;
        border: 1px solid #4caf50;
        border-radius: 0.5rem;
        padding: 1rem;
        margin: 0.5rem 0;
        color: #000000 !important;
    }
</style>
""", unsafe_allow_html=True)

class SIEMDashboard:
    """Main SIEM Dashboard class"""
    
    def __init__(self):
        self.config = config
        self.anomaly_detector = None
        self.logs_data = []
        self.anomaly_results = {}
        
        # Initialize components
        self._init_anomaly_detector()
        self._load_data()
    
    def _init_anomaly_detector(self):
        """Initialize anomaly detector"""
        try:
            self.anomaly_detector = AnomalyDetector()
            self.anomaly_detector.load_models()
        except Exception as e:
            logger.error(f"Error initializing anomaly detector: {e}")
    
    def _load_data(self):
        """Load log data and anomaly results"""
        # Load logs
        logs_dir = "data/logs"
        if os.path.exists(logs_dir):
            for filename in os.listdir(logs_dir):
                if filename.endswith('.json'):
                    filepath = os.path.join(logs_dir, filename)
                    try:
                        with open(filepath, 'r', encoding='utf-8') as f:
                            logs = json.load(f)
                            if isinstance(logs, list):
                                self.logs_data.extend(logs)
                            else:
                                self.logs_data.append(logs)
                    except Exception as e:
                        logger.error(f"Error loading {filepath}: {e}")
        
        # Load anomaly results
        results_file = "data/anomaly_results.json"
        if os.path.exists(results_file):
            try:
                with open(results_file, 'r', encoding='utf-8') as f:
                    self.anomaly_results = json.load(f)
            except Exception as e:
                logger.error(f"Error loading anomaly results: {e}")
    
    def render_header(self):
        """Render dashboard header"""
        st.markdown('<h1 class="main-header">🛡️ AI-SIEM Dashboard</h1>', unsafe_allow_html=True)
        st.markdown("---")
    
    def render_sidebar(self):
        """Render sidebar with controls"""
        st.sidebar.title("🎛️ Controls")
        
        # Refresh interval
        refresh_interval = st.sidebar.slider(
            "Refresh Interval (seconds)",
            min_value=5,
            max_value=60,
            value=10,
            step=5
        )
        
        # Auto-refresh toggle
        auto_refresh = st.sidebar.checkbox("Auto-refresh", value=True)
        
        # Manual refresh button
        if st.sidebar.button("🔄 Refresh Now"):
            self._load_data()
            #st.rerun()
        
        st.sidebar.markdown("---")
        
        # System status
        st.sidebar.subheader("📊 System Status")
        
        # Log collection status
        log_count = len(self.logs_data)
        st.sidebar.metric("Total Logs", log_count)
        
        # Anomaly detection status
        anomaly_count = len(self.anomaly_results.get('anomalies', []))
        st.sidebar.metric("Anomalies Detected", anomaly_count)
        
        # Model status
        if self.anomaly_detector and self.anomaly_detector.is_initialized:
            st.sidebar.success("✅ Models Loaded")
        else:
            st.sidebar.error("❌ Models Not Loaded")
        
        st.sidebar.markdown("---")
        
        # Configuration
        st.sidebar.subheader("⚙️ Configuration")
        if st.sidebar.button("📋 View Config"):
            st.sidebar.json(self.config.config)
        
        return refresh_interval, auto_refresh
    
    def render_overview_metrics(self):
        """Render overview metrics"""
        st.subheader("📈 Overview Metrics")
        
        col1, col2, col3, col4 = st.columns(4)
        
        # Total logs
        with col1:
            st.metric(
                label="Total Logs",
                value=len(self.logs_data),
                delta=len([log for log in self.logs_data if self._is_recent(log, hours=1)])
            )
        
        # Anomalies detected
        with col2:
            anomaly_count = len(self.anomaly_results.get('anomalies', []))
            recent_anomalies = len([a for a in self.anomaly_results.get('anomalies', []) 
                                  if self._is_recent(a, hours=1)])
            st.metric(
                label="Anomalies Detected",
                value=anomaly_count,
                delta=recent_anomalies
            )
        
        # Log sources
        with col3:
            sources = set(log.get('log_source', 'Unknown') for log in self.logs_data)
            st.metric(
                label="Log Sources",
                value=len(sources)
            )
        
        # System health
        with col4:
            if self.anomaly_detector and self.anomaly_detector.is_initialized:
                health_status = "🟢 Healthy"
            else:
                health_status = "🔴 Issues"
            st.metric(
                label="System Health",
                value=health_status
            )
    
    def render_log_volume_chart(self):
        """Render log volume over time chart"""
        st.subheader("📊 Log Volume Over Time")
        
        if not self.logs_data:
            st.warning("No log data available")
            return
        
        # Prepare data for time series
        df = pd.DataFrame(self.logs_data)
        
        # Extract timestamp
        if 'time_generated' in df.columns:
            df['timestamp'] = pd.to_datetime(df['time_generated'])
        elif 'collected_at' in df.columns:
            df['timestamp'] = pd.to_datetime(df['collected_at'])
        else:
            st.error("No timestamp data available")
            return
        
        # Group by hour and count
        df['hour'] = df['timestamp'].dt.floor('H')
        hourly_counts = df.groupby('hour').size().reset_index(name='count')
        
        # Create chart
        fig = px.line(
            hourly_counts,
            x='hour',
            y='count',
            title='Log Volume by Hour',
            labels={'hour': 'Time', 'count': 'Number of Logs'}
        )
        
        fig.update_layout(
            xaxis_title="Time",
            yaxis_title="Number of Logs",
            hovermode='x unified'
        )
        
        st.plotly_chart(fig, use_container_width=True)
    
    def render_anomaly_detection_chart(self):
        """Render anomaly detection results"""
        st.subheader("🚨 Anomaly Detection Results")
        
        if not self.anomaly_results:
            st.warning("No anomaly detection results available")
            return
        
        # Model performance comparison
        summary = self.anomaly_results.get('summary', {})
        if summary:
            models = list(summary.keys())
            anomaly_counts = [summary[model]['anomalies_detected'] for model in models]
            anomaly_rates = [summary[model]['anomaly_rate'] * 100 for model in models]
            
            col1, col2 = st.columns(2)
            
            with col1:
                # Anomaly count by model
                fig1 = px.bar(
                    x=models,
                    y=anomaly_counts,
                    title='Anomalies Detected by Model',
                    labels={'x': 'Model', 'y': 'Anomaly Count'}
                )
                st.plotly_chart(fig1, use_container_width=True)
            
            with col2:
                # Anomaly rate by model
                fig2 = px.bar(
                    x=models,
                    y=anomaly_rates,
                    title='Anomaly Rate by Model (%)',
                    labels={'x': 'Model', 'y': 'Anomaly Rate (%)'}
                )
                st.plotly_chart(fig2, use_container_width=True)
        
        # Recent anomalies
        anomalies = self.anomaly_results.get('anomalies', [])
        if anomalies:
            st.subheader("🔍 Recent Anomalies")
            
            # Filter recent anomalies
            recent_anomalies = [a for a in anomalies if self._is_recent(a, hours=24)]
            
            if recent_anomalies:
                for anomaly in recent_anomalies[:10]:  # Show last 10
                    with st.expander(f"Anomaly by {anomaly['model']} - Score: {anomaly['score']:.3f}"):
                        st.json(anomaly['log_data'])
            else:
                st.success("No recent anomalies detected")
    
    def render_log_source_distribution(self):
        """Render log source distribution"""
        st.subheader("📋 Log Source Distribution")
        
        if not self.logs_data:
            st.warning("No log data available")
            return
        
        # Count by source
        source_counts = {}
        for log in self.logs_data:
            source = log.get('log_source', 'Unknown')
            source_counts[source] = source_counts.get(source, 0) + 1
        
        if source_counts:
            # Create pie chart
            fig = px.pie(
                values=list(source_counts.values()),
                names=list(source_counts.keys()),
                title='Log Distribution by Source'
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Show table
            df = pd.DataFrame([
                {'Source': source, 'Count': count}
                for source, count in source_counts.items()
            ])
            st.dataframe(df, use_container_width=True)
    
    def render_event_type_analysis(self):
        """Render event type analysis"""
        st.subheader("🔍 Event Type Analysis")
        
        if not self.logs_data:
            st.warning("No log data available")
            return
        
        # Extract event types
        event_types = {}
        for log in self.logs_data:
            event_id = log.get('event_id', 'Unknown')
            event_types[event_id] = event_types.get(event_id, 0) + 1
        
        if event_types:
            # Top 10 event types
            top_events = sorted(event_types.items(), key=lambda x: x[1], reverse=True)[:10]
            
            fig = px.bar(
                x=[str(event[0]) for event in top_events],
                y=[event[1] for event in top_events],
                title='Top 10 Event Types',
                labels={'x': 'Event ID', 'y': 'Count'}
            )
            
            st.plotly_chart(fig, use_container_width=True)
    
    def render_real_time_logs(self):
        """Render real-time log stream"""
        st.subheader("⚡ Real-time Log Stream")
        
        if not self.logs_data:
            st.warning("No log data available")
            return
        
        # Show recent logs
        recent_logs = sorted(
            self.logs_data,
            key=lambda x: x.get('time_generated', x.get('collected_at', '')),
            reverse=True
        )[:50]
        
        # Create a simple log viewer
        for log in recent_logs:
            # Normalize common fields for better readability
            timestamp = log.get('time_generated') or log.get('collected_at') or log.get('timestamp') or 'Unknown time'
            source = log.get('log_source') or log.get('source') or 'Unknown source'
            event_id = log.get('event_id') if log.get('event_id') not in (None, '', 'Unknown') else 'N/A'

            # Build a descriptive message if none provided
            if log.get('message'):
                message = str(log.get('message'))
            else:
                # Construct human-friendly fallback from available fields
                parts = []
                if log.get('action'):
                    parts.append(str(log.get('action')))
                if log.get('protocol'):
                    parts.append(str(log.get('protocol')))
                if log.get('direction'):
                    parts.append(str(log.get('direction')))
                src = None
                dst = None
                if log.get('src_ip'):
                    src = f"{log.get('src_ip')}:{log.get('src_port', '')}".rstrip(':')
                if log.get('dst_ip'):
                    dst = f"{log.get('dst_ip')}:{log.get('dst_port', '')}".rstrip(':')
                if src and dst:
                    parts.append(f"{src} -> {dst}")
                message = ' '.join(parts) if parts else 'No additional details'
            
            # Check if this log is associated with an anomaly
            is_anomaly = any(
                a['log_index'] == self.logs_data.index(log)
                for a in self.anomaly_results.get('anomalies', [])
            )
            
            if is_anomaly:
                st.markdown(f"""
                <div class="anomaly-alert">
                    <strong>🚨 ANOMALY</strong> - {timestamp}<br>
                    <strong>Source:</strong> {source} | <strong>Event ID:</strong> {event_id}<br>
                    <strong>Message:</strong> {message[:200]}
                </div>
                """, unsafe_allow_html=True)
            else:
                st.markdown(f"""
                <div class="success-alert">
                    <strong>✅ Normal</strong> - {timestamp}<br>
                    <strong>Source:</strong> {source} | <strong>Event ID:</strong> {event_id}<br>
                    <strong>Message:</strong> {message[:200]}
                </div>
                """, unsafe_allow_html=True)
    
    def _is_recent(self, item, hours=1):
        """Check if item is recent (within specified hours)"""
        try:
            if isinstance(item, dict):
                timestamp_str = item.get('time_generated', item.get('collected_at', item.get('detected_at')))
            else:
                timestamp_str = item.get('time_generated', item.get('collected_at'))
            
            if timestamp_str:
                timestamp = pd.to_datetime(timestamp_str)
                return timestamp > datetime.now() - timedelta(hours=hours)
        except:
            pass
        return False
    
    def run_dashboard(self):
        """Run the main dashboard"""
        self.render_header()
        
        # Sidebar
        refresh_interval, auto_refresh = self.render_sidebar()
        
        # Main content
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "📊 Overview",
            "📈 Log Analysis",
            "🚨 Anomalies",
            "⚡ Real-time",
            "🔧 Settings"
        ])
        
        with tab1:
            self.render_overview_metrics()
            self.render_log_volume_chart()
        
        with tab2:
            self.render_log_source_distribution()
            self.render_event_type_analysis()
        
        with tab3:
            self.render_anomaly_detection_chart()
        
        with tab4:
            self.render_real_time_logs()
        
        with tab5:
            st.subheader("⚙️ System Settings")
            
            # Model training
            if st.button("🤖 Train Models"):
                if self.logs_data:
                    with st.spinner("Training models..."):
                        try:
                            self.anomaly_detector.train_models(self.logs_data)
                            st.success("Models trained successfully!")
                            self._load_data()  # Reload data
                        except Exception as e:
                            st.error(f"Error training models: {e}")
                else:
                    st.warning("No log data available for training")
            
            # Run anomaly detection
            if st.button("🔍 Run Anomaly Detection"):
                if self.logs_data and self.anomaly_detector and self.anomaly_detector.is_initialized:
                    with st.spinner("Running anomaly detection..."):
                        try:
                            results = self.anomaly_detector.detect_anomalies(self.logs_data)
                            
                            # Save results
                            results_file = "data/anomaly_results.json"
                            os.makedirs(os.path.dirname(results_file), exist_ok=True)
                            
                            with open(results_file, 'w', encoding='utf-8') as f:
                                json.dump(results, f, indent=2, default=str, ensure_ascii=False)
                            
                            self.anomaly_results = results
                            st.success("Anomaly detection completed!")
                            
                        except Exception as e:
                            st.error(f"Error running anomaly detection: {e}")
                else:
                    st.warning("Models not ready or no log data available")
            
            # Configuration
            st.subheader("📋 Configuration")
            st.json(self.config.config)
        
        # Auto-refresh
        if auto_refresh:
            time.sleep(refresh_interval)
            st.rerun()

def main():
    """Main function"""
    try:
        dashboard = SIEMDashboard()
        dashboard.run_dashboard()
    except Exception as e:
        st.error(f"Error running dashboard: {e}")
        logger.error(f"Dashboard error: {e}")

if __name__ == "__main__":
    main() 