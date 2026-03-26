import requests
import json
import logging
from datetime import datetime
from typing import Optional, Dict, Any
from config import Config

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class TelegramAlertSystem:
    def __init__(self, bot_token: str = None, chat_id: str = None):
        self.bot_token = bot_token or Config.TELEGRAM_BOT_TOKEN
        self.chat_id = chat_id or Config.TELEGRAM_CHAT_ID
        
        if not self.bot_token or not self.chat_id or self.bot_token == "test_token":
            logger.warning("Telegram bot not configured - using mock mode")
            self.mock_mode = True
        else:
            self.mock_mode = False
        
        self.base_url = f"https://api.telegram.org/bot{self.bot_token}"
        
    def send_alert(self, message: str, parse_mode: str = "HTML") -> bool:
        """Send a simple text alert to Telegram"""
        if self.mock_mode:
            logger.info(f"[MOCK] Telegram Alert: {message[:100]}...")
            return True
            
        try:
            url = f"{self.base_url}/sendMessage"
            
            payload = {
                "chat_id": self.chat_id,
                "text": message,
                "parse_mode": parse_mode
            }
            
            response = requests.post(url, json=payload, timeout=10)
            response.raise_for_status()
            
            logger.info("Alert sent successfully to Telegram")
            return True
            
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to send Telegram alert: {e}")
            return False
        except Exception as e:
            logger.error(f"Unexpected error sending Telegram alert: {e}")
            return False
    
    def send_phishing_alert(self, email_data: Dict[str, Any]) -> bool:
        """Send a formatted phishing alert"""
        try:
            risk_level = email_data.get('risk_level', 'UNKNOWN')
            risk_score = email_data.get('risk_score', 0)
            sender = email_data.get('sender', 'Unknown')
            subject = email_data.get('subject', 'No Subject')
            
            # Create formatted message
            message = f"""
🚨 <b>PHISHING ALERT DETECTED</b> 🚨

<b>Risk Level:</b> {risk_level}
<b>Risk Score:</b> {risk_score}
<b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

<b>📧 Email Details:</b>
<b>From:</b> {sender}
<b>Subject:</b> {subject}

<b>⚠️ Risk Factors:</b>
"""
            
            # Add risk factors
            risk_factors = email_data.get('risk_factors', [])
            for factor in risk_factors[:5]:  # Limit to first 5 factors
                message += f"• {factor}\n"
            
            if len(risk_factors) > 5:
                message += f"... and {len(risk_factors) - 5} more factors\n"
            
            # Add ML prediction if available
            ml_result = email_data.get('ml_prediction')
            if ml_result:
                confidence = ml_result.get('confidence', 0)
                message += f"\n<b>🤖 ML Analysis:</b>\n"
                message += f"• Phishing Probability: {confidence:.1%}\n"
            
            message += f"\n<b>🔍 Recommended Action:</b> Delete this email immediately!"
            
            return self.send_alert(message)
            
        except Exception as e:
            logger.error(f"Error formatting phishing alert: {e}")
            return self.send_alert(f"🚨 Phishing alert detected! Risk Level: {risk_level}")
    
    def send_spam_alert(self, email_data: Dict[str, Any]) -> bool:
        """Send a formatted spam alert"""
        try:
            risk_score = email_data.get('risk_score', 0)
            sender = email_data.get('sender', 'Unknown')
            subject = email_data.get('subject', 'No Subject')
            
            message = f"""
📧 <b>SPAM ALERT</b> 📧

<b>Risk Score:</b> {risk_score}
<b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

<b>📧 Email Details:</b>
<b>From:</b> {sender}
<b>Subject:</b> {subject}

<b>⚠️ Risk Factors:</b>
"""
            
            risk_factors = email_data.get('risk_factors', [])
            for factor in risk_factors[:3]:  # Limit to first 3 factors for spam
                message += f"• {factor}\n"
            
            message += f"\n<b>🔍 Recommended Action:</b> Move to spam folder"
            
            return self.send_alert(message)
            
        except Exception as e:
            logger.error(f"Error formatting spam alert: {e}")
            return self.send_alert(f"📧 Spam alert detected! Risk Score: {risk_score}")
    
    def send_system_alert(self, message: str, alert_type: str = "INFO") -> bool:
        """Send system status or error alerts"""
        try:
            icons = {
                "INFO": "ℹ️",
                "WARNING": "⚠️",
                "ERROR": "❌",
                "SUCCESS": "✅"
            }
            
            icon = icons.get(alert_type, "ℹ️")
            formatted_message = f"{icon} <b>{alert_type}</b>\n\n{message}"
            
            return self.send_alert(formatted_message)
            
        except Exception as e:
            logger.error(f"Error sending system alert: {e}")
            return False
    
    def send_daily_report(self, stats: Dict[str, Any]) -> bool:
        """Send daily statistics report"""
        try:
            message = f"""
📊 <b>Daily Phishing Detection Report</b>
<b>Date:</b> {datetime.now().strftime('%Y-%m-%d')}

<b>📈 Statistics:</b>
• Total Emails Processed: {stats.get('total_emails', 0)}
• Phishing Detected: {stats.get('phishing_count', 0)}
• Spam Detected: {stats.get('spam_count', 0)}
• Legitimate Emails: {stats.get('legitimate_count', 0)}

<b>🎯 Detection Rate:</b> {stats.get('detection_rate', 0):.1%}

<b>⏰ Average Processing Time:</b> {stats.get('avg_processing_time', 0):.2f}s

<b>🔥 Top Risk Factors:</b>
"""
            
            top_factors = stats.get('top_risk_factors', [])
            for factor, count in top_factors[:5]:
                message += f"• {factor}: {count}\n"
            
            return self.send_alert(message)
            
        except Exception as e:
            logger.error(f"Error sending daily report: {e}")
            return False
    
    def test_connection(self) -> bool:
        """Test Telegram bot connection"""
        if self.mock_mode:
            logger.info("[MOCK] Telegram bot connection test successful")
            return True
            
        try:
            url = f"{self.base_url}/getMe"
            response = requests.get(url, timeout=5)
            response.raise_for_status()
            
            bot_info = response.json()
            if bot_info.get('ok'):
                logger.info(f"Telegram bot connection successful: @{bot_info['result']['username']}")
                return True
            else:
                logger.error("Telegram bot connection failed")
                return False
                
        except Exception as e:
            logger.error(f"Error testing Telegram connection: {e}")
            return False
    
    def send_file_alert(self, file_path: str, caption: str = "") -> bool:
        """Send a file as an alert (for logs or reports)"""
        try:
            url = f"{self.base_url}/sendDocument"
            
            with open(file_path, 'rb') as file:
                files = {'document': file}
                data = {
                    'chat_id': self.chat_id,
                    'caption': caption
                }
                
                response = requests.post(url, files=files, data=data, timeout=30)
                response.raise_for_status()
                
            logger.info(f"File sent successfully: {file_path}")
            return True
            
        except Exception as e:
            logger.error(f"Error sending file: {e}")
            return False

def create_alert_buttons():
    """Create inline keyboard buttons for alert actions"""
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🗑️ Delete Email", "callback_data": "delete_email"},
                {"text": "📧 Mark as Spam", "callback_data": "mark_spam"}
            ],
            [
                {"text": "🔍 More Details", "callback_data": "more_details"},
                {"text": "⚙️ Settings", "callback_data": "settings"}
            ]
        ]
    }
    return json.dumps(keyboard)

if __name__ == "__main__":
    # Test the Telegram alert system
    import os
    
    # Check if configuration exists
    if not Config.TELEGRAM_BOT_TOKEN or not Config.TELEGRAM_CHAT_ID:
        print("Please configure TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env file")
        exit(1)
    
    alert_system = TelegramAlertSystem()
    
    # Test connection
    if alert_system.test_connection():
        print("✅ Telegram bot connection successful")
        
        # Send test alert
        test_email_data = {
            'risk_level': 'HIGH',
            'risk_score': 8,
            'sender': 'security@paypa1-security.com',
            'subject': 'URGENT: Account Verification Required',
            'risk_factors': [
                'Keyword \'urgent\' found 1 time(s) (+2)',
                'Domain similar to paypal.com: paypa1-security.com (+4)',
                'Urgency phrase detected: \'account will be\' (+2)'
            ],
            'ml_prediction': {
                'is_phishing': True,
                'confidence': 0.95
            }
        }
        
        alert_system.send_phishing_alert(test_email_data)
        print("✅ Test phishing alert sent")
        
    else:
        print("❌ Failed to connect to Telegram bot")
