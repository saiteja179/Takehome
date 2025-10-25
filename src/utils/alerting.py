#!/usr/bin/env python3
"""
Alerting and Notification System for DDoS Detection
"""

import json
import logging
import smtplib
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from collections import deque
import threading
import time
import os

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AlertManager:
    """Manage alerts and notifications for DDoS detection"""
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize alert manager"""
        
        # Load configuration
        if config_path and os.path.exists(config_path):
            with open(config_path, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = self._get_default_config()
        
        # Alert history
        self.alert_history = deque(maxlen=1000)
        self.active_alerts = {}
        
        # Rate limiting
        self.rate_limiter = {}
        
        # Alert statistics
        self.stats = {
            'total_alerts': 0,
            'alerts_by_severity': {},
            'alerts_by_type': {},
            'notifications_sent': 0,
            'notifications_failed': 0
        }
        
        # Threading for async notifications
        self.notification_queue = deque()
        self.notification_thread = None
        self.running = False
        
        logger.info("Alert Manager initialized")
    
    def _get_default_config(self) -> Dict:
        """Get default configuration"""
        return {
            'alert_channels': {
                'email': {
                    'enabled': False,
                    'smtp_server': 'smtp.gmail.com',
                    'smtp_port': 587,
                    'from_email': 'alerts@example.com',
                    'to_emails': ['admin@example.com'],
                    'username': '',
                    'password': ''
                },
                'slack': {
                    'enabled': False,
                    'webhook_url': ''
                },
                'webhook': {
                    'enabled': False,
                    'url': 'http://localhost:8080/alerts'
                },
                'log_file': {
                    'enabled': True,
                    'path': 'alerts.log'
                }
            },
            'severity_levels': {
                'CRITICAL': {
                    'threshold': 0.9,
                    'cooldown': 60,
                    'channels': ['email', 'slack', 'log_file']
                },
                'HIGH': {
                    'threshold': 0.7,
                    'cooldown': 300,
                    'channels': ['slack', 'log_file']
                },
                'MEDIUM': {
                    'threshold': 0.5,
                    'cooldown': 600,
                    'channels': ['log_file']
                },
                'LOW': {
                    'threshold': 0.3,
                    'cooldown': 1800,
                    'channels': ['log_file']
                }
            },
            'rate_limits': {
                'per_ip': {
                    'max_alerts': 10,
                    'window_seconds': 3600
                },
                'global': {
                    'max_alerts': 100,
                    'window_seconds': 3600
                }
            }
        }
    
    def create_alert(self, detection_result: Dict) -> Optional[Dict]:
        """Create an alert from detection result"""
        
        # Determine severity
        severity = self._determine_severity(detection_result)
        
        # Check rate limits
        if not self._check_rate_limit(detection_result.get('source_ip', 'unknown')):
            logger.debug(f"Rate limit exceeded for {detection_result.get('source_ip')}")
            return None
        
        # Check cooldown
        alert_key = f"{detection_result.get('source_ip')}_{detection_result.get('attack_type')}"
        if not self._check_cooldown(alert_key, severity):
            logger.debug(f"Alert in cooldown period: {alert_key}")
            return None
        
        # Create alert
        alert = {
            'alert_id': f"alert_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{self.stats['total_alerts']}",
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'attack_type': detection_result.get('attack_type', 'UNKNOWN'),
            'source_ip': detection_result.get('source_ip', 'unknown'),
            'dest_ip': detection_result.get('dest_ip', 'unknown'),
            'confidence': detection_result.get('confidence', 0.0),
            'details': {
                'anomaly_score': detection_result.get('anomaly_score', 0.0),
                'requests_per_minute': detection_result.get('requests_per_minute', 0),
                'unique_ports': detection_result.get('unique_ports', 0),
                'bytes_ratio': detection_result.get('bytes_ratio', 0.0),
                'packet_size': detection_result.get('packet_size', 0),
                'response_time_ms': detection_result.get('response_time_ms', 0)
            },
            'status': 'NEW'
        }
        
        # Add to history and active alerts
        self.alert_history.append(alert)
        self.active_alerts[alert['alert_id']] = alert
        
        # Update statistics
        self.stats['total_alerts'] += 1
        self.stats['alerts_by_severity'][severity] = self.stats['alerts_by_severity'].get(severity, 0) + 1
        self.stats['alerts_by_type'][alert['attack_type']] = self.stats['alerts_by_type'].get(alert['attack_type'], 0) + 1
        
        # Queue for notification
        self._queue_notification(alert)
        
        logger.info(f"Alert created: {alert['alert_id']} - {severity} - {alert['attack_type']}")
        
        return alert
    
    def _determine_severity(self, detection_result: Dict) -> str:
        """Determine alert severity based on detection result"""
        confidence = detection_result.get('confidence', 0.0)
        
        for severity, config in self.config['severity_levels'].items():
            if confidence >= config['threshold']:
                return severity
        
        return 'LOW'
    
    def _check_rate_limit(self, source_ip: str) -> bool:
        """Check if rate limit is exceeded"""
        current_time = time.time()
        
        # Check per-IP rate limit
        ip_key = f"ip_{source_ip}"
        if ip_key in self.rate_limiter:
            window_start = current_time - self.config['rate_limits']['per_ip']['window_seconds']
            recent_alerts = [t for t in self.rate_limiter[ip_key] if t > window_start]
            
            if len(recent_alerts) >= self.config['rate_limits']['per_ip']['max_alerts']:
                return False
            
            self.rate_limiter[ip_key] = recent_alerts + [current_time]
        else:
            self.rate_limiter[ip_key] = [current_time]
        
        # Check global rate limit
        global_key = "global"
        if global_key in self.rate_limiter:
            window_start = current_time - self.config['rate_limits']['global']['window_seconds']
            recent_alerts = [t for t in self.rate_limiter[global_key] if t > window_start]
            
            if len(recent_alerts) >= self.config['rate_limits']['global']['max_alerts']:
                return False
            
            self.rate_limiter[global_key] = recent_alerts + [current_time]
        else:
            self.rate_limiter[global_key] = [current_time]
        
        return True
    
    def _check_cooldown(self, alert_key: str, severity: str) -> bool:
        """Check if alert is in cooldown period"""
        if alert_key not in self.active_alerts:
            return True
        
        last_alert = self.active_alerts[alert_key]
        cooldown_seconds = self.config['severity_levels'][severity]['cooldown']
        
        last_alert_time = datetime.fromisoformat(last_alert['timestamp'])
        if datetime.now() - last_alert_time > timedelta(seconds=cooldown_seconds):
            return True
        
        return False
    
    def _queue_notification(self, alert: Dict):
        """Queue alert for notification"""
        severity_config = self.config['severity_levels'][alert['severity']]
        channels = severity_config['channels']
        
        for channel in channels:
            if self.config['alert_channels'][channel]['enabled']:
                self.notification_queue.append({
                    'alert': alert,
                    'channel': channel
                })
    
    def start_notification_service(self):
        """Start the notification service"""
        self.running = True
        self.notification_thread = threading.Thread(target=self._notification_worker)
        self.notification_thread.start()
        logger.info("Notification service started")
    
    def stop_notification_service(self):
        """Stop the notification service"""
        self.running = False
        if self.notification_thread:
            self.notification_thread.join()
        logger.info("Notification service stopped")
    
    def _notification_worker(self):
        """Worker thread for sending notifications"""
        while self.running:
            if self.notification_queue:
                notification = self.notification_queue.popleft()
                self._send_notification(notification['alert'], notification['channel'])
            else:
                time.sleep(1)
    
    def _send_notification(self, alert: Dict, channel: str):
        """Send notification through specified channel"""
        try:
            if channel == 'email':
                self._send_email_alert(alert)
            elif channel == 'slack':
                self._send_slack_alert(alert)
            elif channel == 'webhook':
                self._send_webhook_alert(alert)
            elif channel == 'log_file':
                self._log_alert(alert)
            
            self.stats['notifications_sent'] += 1
            
        except Exception as e:
            logger.error(f"Failed to send notification via {channel}: {e}")
            self.stats['notifications_failed'] += 1
    
    def _send_email_alert(self, alert: Dict):
        """Send email alert"""
        config = self.config['alert_channels']['email']
        
        # Create message
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"[{alert['severity']}] DDoS Alert: {alert['attack_type']}"
        msg['From'] = config['from_email']
        msg['To'] = ', '.join(config['to_emails'])
        
        # Create email body
        html = f"""
        <html>
            <body>
                <h2>DDoS Attack Alert</h2>
                <p><strong>Alert ID:</strong> {alert['alert_id']}</p>
                <p><strong>Severity:</strong> {alert['severity']}</p>
                <p><strong>Attack Type:</strong> {alert['attack_type']}</p>
                <p><strong>Source IP:</strong> {alert['source_ip']}</p>
                <p><strong>Target IP:</strong> {alert['dest_ip']}</p>
                <p><strong>Confidence:</strong> {alert['confidence']:.2%}</p>
                <p><strong>Timestamp:</strong> {alert['timestamp']}</p>
                
                <h3>Details</h3>
                <ul>
                    <li>Anomaly Score: {alert['details']['anomaly_score']:.3f}</li>
                    <li>Requests/min: {alert['details']['requests_per_minute']}</li>
                    <li>Unique Ports: {alert['details']['unique_ports']}</li>
                    <li>Bytes Ratio: {alert['details']['bytes_ratio']:.2f}</li>
                    <li>Packet Size: {alert['details']['packet_size']}</li>
                    <li>Response Time: {alert['details']['response_time_ms']:.2f} ms</li>
                </ul>
                
                <p><em>This is an automated alert from the DDoS Detection System</em></p>
            </body>
        </html>
        """
        
        msg.attach(MIMEText(html, 'html'))
        
        # Send email
        with smtplib.SMTP(config['smtp_server'], config['smtp_port']) as server:
            server.starttls()
            if config['username'] and config['password']:
                server.login(config['username'], config['password'])
            server.send_message(msg)
        
        logger.info(f"Email alert sent for {alert['alert_id']}")
    
    def _send_slack_alert(self, alert: Dict):
        """Send Slack alert"""
        config = self.config['alert_channels']['slack']
        
        # Create Slack message
        severity_color = {
            'CRITICAL': 'danger',
            'HIGH': 'warning', 
            'MEDIUM': 'warning',
            'LOW': 'good'
        }.get(alert['severity'], 'warning')
        
        message = {
            'text': f"*[{alert['severity']}] DDoS Attack Detected*",
            'attachments': [{
                'color': severity_color,
                'fields': [
                    {'title': 'Attack Type', 'value': alert['attack_type'], 'short': True},
                    {'title': 'Source IP', 'value': alert['source_ip'], 'short': True},
                    {'title': 'Target IP', 'value': alert['dest_ip'], 'short': True},
                    {'title': 'Confidence', 'value': f"{alert['confidence']:.2%}", 'short': True},
                    {'title': 'Requests/min', 'value': str(alert['details']['requests_per_minute']), 'short': True},
                    {'title': 'Anomaly Score', 'value': f"{alert['details']['anomaly_score']:.3f}", 'short': True},
                    {'title': 'Alert ID', 'value': alert['alert_id'], 'short': False},
                    {'title': 'Time', 'value': alert['timestamp'], 'short': False}
                ],
                'footer': 'DDoS Detection System',
                'ts': int(datetime.now().timestamp())
            }]
        }
        
        # Send to Slack
        response = requests.post(config['webhook_url'], json=message)
        response.raise_for_status()
        
        logger.info(f"Slack alert sent for {alert['alert_id']}")
    
    def _send_webhook_alert(self, alert: Dict):
        """Send webhook alert"""
        config = self.config['alert_channels']['webhook']
        
        # Send to webhook
        response = requests.post(config['url'], json=alert, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Webhook alert sent for {alert['alert_id']}")
    
    def _log_alert(self, alert: Dict):
        """Log alert to file"""
        config = self.config['alert_channels']['log_file']
        
        # Create log directory if it doesn't exist
        log_dir = os.path.dirname(config['path'])
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
        
        with open(config['path'], 'a') as f:
            f.write(json.dumps(alert) + '\n')
        
        logger.debug(f"Alert logged to file: {alert['alert_id']}")
    
    def update_alert_status(self, alert_id: str, status: str, notes: Optional[str] = None):
        """Update alert status"""
        if alert_id in self.active_alerts:
            self.active_alerts[alert_id]['status'] = status
            
            if notes:
                self.active_alerts[alert_id]['notes'] = notes
            
            if status in ['RESOLVED', 'ACKNOWLEDGED', 'FALSE_POSITIVE']:
                self.active_alerts[alert_id]['resolved_at'] = datetime.now().isoformat()
                # Move to history
                del self.active_alerts[alert_id]
        
        logger.info(f"Alert {alert_id} status updated to {status}")
    
    def get_active_alerts(self) -> List[Dict]:
        """Get list of active alerts"""
        return list(self.active_alerts.values())
    
    def get_alert_statistics(self) -> Dict:
        """Get alert statistics"""
        stats = self.stats.copy()
        stats['active_alerts_count'] = len(self.active_alerts)
        stats['recent_alerts'] = list(self.alert_history)[-10:]
        
        # Calculate alert rate
        if self.alert_history:
            oldest_alert = self.alert_history[0]
            newest_alert = self.alert_history[-1]
            time_span = (datetime.fromisoformat(newest_alert['timestamp']) - 
                        datetime.fromisoformat(oldest_alert['timestamp'])).total_seconds()
            if time_span > 0:
                stats['alerts_per_hour'] = (len(self.alert_history) / time_span) * 3600
        
        return stats
    
    def clear_old_alerts(self, hours: int = 24):
        """Clear alerts older than specified hours"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        # Clear from active alerts
        alerts_to_remove = []
        for alert_id, alert in self.active_alerts.items():
            alert_time = datetime.fromisoformat(alert['timestamp'])
            if alert_time < cutoff_time:
                alerts_to_remove.append(alert_id)
        
        for alert_id in alerts_to_remove:
            del self.active_alerts[alert_id]
        
        logger.info(f"Cleared {len(alerts_to_remove)} old alerts")
        
        return len(alerts_to_remove)
    
    def get_alert_summary(self, hours: int = 24) -> Dict:
        """Get alert summary for specified time period"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent_alerts = [a for a in self.alert_history 
                        if datetime.fromisoformat(a['timestamp']) > cutoff_time]
        
        summary = {
            'time_period_hours': hours,
            'total_alerts': len(recent_alerts),
            'by_severity': {},
            'by_attack_type': {},
            'top_source_ips': {},
            'top_dest_ips': {}
        }
        
        for alert in recent_alerts:
            # By severity
            severity = alert['severity']
            summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
            
            # By attack type
            attack_type = alert['attack_type']
            summary['by_attack_type'][attack_type] = summary['by_attack_type'].get(attack_type, 0) + 1
            
            # Top source IPs
            source_ip = alert['source_ip']
            summary['top_source_ips'][source_ip] = summary['top_source_ips'].get(source_ip, 0) + 1
            
            # Top dest IPs
            dest_ip = alert['dest_ip']
            summary['top_dest_ips'][dest_ip] = summary['top_dest_ips'].get(dest_ip, 0) + 1
        
        # Sort and limit top IPs
        summary['top_source_ips'] = dict(sorted(summary['top_source_ips'].items(), 
                                               key=lambda x: x[1], reverse=True)[:10])
        summary['top_dest_ips'] = dict(sorted(summary['top_dest_ips'].items(), 
                                             key=lambda x: x[1], reverse=True)[:10])
        
        return summary


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Alert Manager for DDoS Detection')
    parser.add_argument('--config', help='Configuration file')
    parser.add_argument('--test', action='store_true', help='Send test alert')
    
    args = parser.parse_args()
    
    # Initialize alert manager
    manager = AlertManager(config_path=args.config)
    
    # Start notification service
    manager.start_notification_service()
    
    if args.test:
        # Create test alert
        test_detection = {
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.1.1',
            'attack_type': 'SYN_FLOOD',
            'confidence': 0.95,
            'anomaly_score': -1.5,
            'requests_per_minute': 500,
            'unique_ports': 10,
            'bytes_ratio': 0.1,
            'packet_size': 60,
            'response_time_ms': 0
        }
        
        alert = manager.create_alert(test_detection)
        if alert:
            logger.info(f"Test alert created: {alert['alert_id']}")
        
        # Wait for notifications to be sent
        time.sleep(5)
    
    # Print statistics
    stats = manager.get_alert_statistics()
    logger.info(f"\nAlert Statistics:")
    logger.info(f"  Total alerts: {stats['total_alerts']}")
    logger.info(f"  Active alerts: {stats['active_alerts_count']}")
    logger.info(f"  Notifications sent: {stats['notifications_sent']}")
    
    # Get summary
    summary = manager.get_alert_summary(24)
    logger.info(f"\n24-Hour Alert Summary:")
    logger.info(f"  Total: {summary['total_alerts']}")
    logger.info(f"  By severity: {summary['by_severity']}")
    logger.info(f"  By type: {summary['by_attack_type']}")
    
    # Stop notification service
    manager.stop_notification_service()


if __name__ == "__main__":
    main()