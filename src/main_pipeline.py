import logging
import time
from datetime import datetime
from typing import Dict, Any, Optional
import json
import os

from config import Config
from ml_model import PhishingDetector
from risk_scorer import RiskScorer
from telegram_alerts import TelegramAlertSystem
from email_listener import EmailListener

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/phishing_detector.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class PhishingDetectionPipeline:
    def __init__(self):
        # Initialize components
        self.ml_detector = PhishingDetector()
        self.risk_scorer = RiskScorer()
        self.alert_system = TelegramAlertSystem()
        self.email_listener = EmailListener()
        
        # Statistics
        self.stats = {
            'total_emails': 0,
            'phishing_count': 0,
            'spam_count': 0,
            'legitimate_count': 0,
            'start_time': datetime.now(),
            'processing_times': []
        }
        
        # Load ML model
        try:
            self.ml_detector.load_model()
            logger.info("ML model loaded successfully")
        except FileNotFoundError:
            logger.warning("ML model not found. Training with sample data...")
            self.train_initial_model()
    
    def train_initial_model(self):
        """Train initial model with sample data"""
        try:
            from ml_model import create_training_data
            emails, labels = create_training_data()
            accuracy, report = self.ml_detector.train_model(emails, labels)
            logger.info(f"Initial model trained with accuracy: {accuracy:.4f}")
        except Exception as e:
            logger.error(f"Failed to train initial model: {e}")
    
    def process_email(self, email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single email through the detection pipeline"""
        start_time = time.time()
        
        try:
            # Extract email content
            subject = email_data.get('subject', '')
            sender = email_data.get('sender', '')
            body = email_data.get('body', '')
            
            # Combine subject and body for analysis
            full_text = f"{subject} {body}"
            
            # ML Prediction
            ml_result = self.ml_detector.predict(full_text)
            
            # Risk Scoring
            risk_result = self.risk_scorer.calculate_risk_score(
                full_text, sender, subject
            )
            
            # Combine results
            final_result = self.combine_results(ml_result, risk_result, email_data)
            
            # Update statistics
            self.update_statistics(final_result)
            
            # Send alerts if necessary
            self.send_alerts(final_result)
            
            # Log the result
            self.log_email_analysis(final_result)
            
            # Calculate processing time
            processing_time = time.time() - start_time
            self.stats['processing_times'].append(processing_time)
            
            final_result['processing_time'] = processing_time
            
            logger.info(f"Processed email from {sender} - Risk: {final_result['risk_level']}")
            
            return final_result
            
        except Exception as e:
            logger.error(f"Error processing email: {e}")
            return {
                'error': str(e),
                'risk_level': 'ERROR',
                'processing_time': time.time() - start_time
            }
    
    def combine_results(self, ml_result: Dict[str, Any], risk_result: Dict[str, Any], 
                       email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Combine ML and risk scoring results"""
        
        # Determine final risk level
        ml_is_phishing = ml_result.get('is_phishing', False)
        ml_confidence = ml_result.get('confidence', 0)
        risk_score = risk_result.get('total_score', 0)
        risk_level = risk_result.get('risk_level', 'LOW')
        
        # Enhanced risk calculation
        final_risk_score = risk_score
        if ml_is_phishing:
            final_risk_score += ml_confidence * 5  # Weight ML confidence heavily
        
        # Determine final risk level
        if final_risk_score >= Config.HIGH_RISK_THRESHOLD or (ml_is_phishing and ml_confidence > 0.8):
            final_risk_level = "HIGH"
        elif final_risk_score >= Config.RISK_THRESHOLD or ml_is_phishing:
            final_risk_level = "MEDIUM"
        else:
            final_risk_level = "LOW"
        
        # Determine email type
        if final_risk_level == "HIGH" or (ml_is_phishing and ml_confidence > 0.7):
            email_type = "PHISHING"
        elif final_risk_level == "MEDIUM" or ml_is_phishing:
            email_type = "SPAM"
        else:
            email_type = "LEGITIMATE"
        
        return {
            'email_data': email_data,
            'ml_prediction': ml_result,
            'risk_analysis': risk_result,
            'final_risk_score': final_risk_score,
            'risk_level': final_risk_level,
            'email_type': email_type,
            'timestamp': datetime.now().isoformat(),
            'requires_action': final_risk_level in ['HIGH', 'MEDIUM']
        }
    
    def send_alerts(self, result: Dict[str, Any]):
        """Send appropriate alerts based on email analysis"""
        try:
            if result['email_type'] == 'PHISHING':
                self.alert_system.send_phishing_alert(result)
            elif result['email_type'] == 'SPAM':
                self.alert_system.send_spam_alert(result)
        except Exception as e:
            logger.error(f"Error sending alerts: {e}")
    
    def update_statistics(self, result: Dict[str, Any]):
        """Update processing statistics"""
        self.stats['total_emails'] += 1
        
        email_type = result.get('email_type', 'UNKNOWN')
        if email_type == 'PHISHING':
            self.stats['phishing_count'] += 1
        elif email_type == 'SPAM':
            self.stats['spam_count'] += 1
        elif email_type == 'LEGITIMATE':
            self.stats['legitimate_count'] += 1
    
    def log_email_analysis(self, result: Dict[str, Any]):
        """Log email analysis for debugging and monitoring"""
        try:
            log_entry = {
                'timestamp': result['timestamp'],
                'sender': result['email_data'].get('sender', 'Unknown'),
                'subject': result['email_data'].get('subject', 'No Subject'),
                'email_type': result['email_type'],
                'risk_level': result['risk_level'],
                'risk_score': result['final_risk_score'],
                'ml_confidence': result['ml_prediction'].get('confidence', 0),
                'processing_time': result.get('processing_time', 0)
            }
            
            # Save to daily log file
            log_filename = f"logs/email_analysis_{datetime.now().strftime('%Y%m%d')}.jsonl"
            os.makedirs(os.path.dirname(log_filename), exist_ok=True)
            
            with open(log_filename, 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
                
        except Exception as e:
            logger.error(f"Error logging email analysis: {e}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get current processing statistics"""
        stats = self.stats.copy()
        
        # Calculate derived statistics
        if stats['total_emails'] > 0:
            stats['detection_rate'] = (stats['phishing_count'] + stats['spam_count']) / stats['total_emails']
            stats['phishing_rate'] = stats['phishing_count'] / stats['total_emails']
        else:
            stats['detection_rate'] = 0
            stats['phishing_rate'] = 0
        
        # Calculate average processing time
        if stats['processing_times']:
            stats['avg_processing_time'] = sum(stats['processing_times']) / len(stats['processing_times'])
        else:
            stats['avg_processing_time'] = 0
        
        # Calculate uptime
        stats['uptime'] = (datetime.now() - stats['start_time']).total_seconds()
        
        return stats
    
    def start_monitoring(self, check_interval: int = 60):
        """Start continuous email monitoring"""
        logger.info("Starting phishing detection pipeline...")
        
        # Test Telegram connection
        if not self.alert_system.test_connection():
            logger.error("Failed to connect to Telegram bot. Please check configuration.")
            return
        
        # Send startup alert
        self.alert_system.send_system_alert(
            "🤖 Phishing Detection System Started\n"
            f"Monitoring emails every {check_interval} seconds",
            "SUCCESS"
        )
        
        try:
            # Start email monitoring
            self.email_listener.monitor_emails(
                callback_func=self.process_email,
                check_interval=check_interval
            )
        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user")
        except Exception as e:
            logger.error(f"Error in monitoring loop: {e}")
        finally:
            # Send shutdown alert
            stats = self.get_statistics()
            self.alert_system.send_system_alert(
                f"🛑 Phishing Detection System Stopped\n"
                f"Total emails processed: {stats['total_emails']}\n"
                f"Phishing detected: {stats['phishing_count']}\n"
                f"Spam detected: {stats['spam_count']}",
                "INFO"
            )
    
    def process_single_email(self, email_text: str, sender: str = None, subject: str = None) -> Dict[str, Any]:
        """Process a single email text (for testing)"""
        email_data = {
            'subject': subject or 'Test Email',
            'sender': sender or 'test@example.com',
            'body': email_text,
            'date': datetime.now().strftime('%a, %d %b %Y %H:%M:%S %z'),
            'recipient': 'user@example.com',
            'attachments': [],
            'raw_headers': ''
        }
        
        return self.process_email(email_data)
    
    def send_daily_report(self):
        """Send daily statistics report"""
        stats = self.get_statistics()
        
        # Calculate top risk factors (simplified)
        top_factors = [
            ("Suspicious keywords detected", stats['phishing_count']),
            ("Urgency indicators", stats['spam_count']),
            ("URL analysis", stats['phishing_count'] // 2)
        ]
        
        report_data = {
            'total_emails': stats['total_emails'],
            'phishing_count': stats['phishing_count'],
            'spam_count': stats['spam_count'],
            'legitimate_count': stats['legitimate_count'],
            'detection_rate': stats['detection_rate'],
            'avg_processing_time': stats['avg_processing_time'],
            'top_risk_factors': top_factors
        }
        
        self.alert_system.send_daily_report(report_data)

if __name__ == "__main__":
    # Test the pipeline
    pipeline = PhishingDetectionPipeline()
    
    # Test with sample emails
    test_emails = [
        {
            'text': "URGENT: Verify your PayPal account immediately or it will be suspended. Click here: http://paypa1-security.com/verify",
            'sender': 'security@paypa1-security.com',
            'subject': 'URGENT: Account Verification Required'
        },
        {
            'text': "Team meeting scheduled for tomorrow at 2 PM in conference room B. Please confirm your attendance.",
            'sender': 'hr@company.com',
            'subject': 'Team Meeting Tomorrow'
        },
        {
            'text': "Congratulations! You have won $1,000,000 in our lottery. Click here to claim your prize now!",
            'sender': 'lottery@winner.com',
            'subject': 'You Won!!!'
        }
    ]
    
    print("Testing phishing detection pipeline...")
    print("=" * 60)
    
    for i, test_email in enumerate(test_emails, 1):
        print(f"\nTest Email {i}:")
        print(f"From: {test_email['sender']}")
        print(f"Subject: {test_email['subject']}")
        print(f"Text: {test_email['text'][:100]}...")
        
        result = pipeline.process_single_email(
            test_email['text'],
            test_email['sender'],
            test_email['subject']
        )
        
        print(f"Result: {result['email_type']} (Risk: {result['risk_level']}, Score: {result['final_risk_score']})")
        print("-" * 40)
    
    # Show statistics
    stats = pipeline.get_statistics()
    print(f"\nFinal Statistics:")
    print(f"Total emails: {stats['total_emails']}")
    print(f"Phishing: {stats['phishing_count']}")
    print(f"Spam: {stats['spam_count']}")
    print(f"Legitimate: {stats['legitimate_count']}")
    print(f"Detection rate: {stats['detection_rate']:.1%}")
    
    print("\nTo start monitoring, run: python main_pipeline.py --monitor")
