import sqlite3
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from contextlib import contextmanager
import os

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DatabaseManager:
    def __init__(self, db_path: str = "phishing_detector.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database with required tables"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Email analysis table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS email_analysis (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    sender TEXT,
                    subject TEXT,
                    email_type TEXT,
                    risk_level TEXT,
                    risk_score REAL,
                    ml_confidence REAL,
                    processing_time REAL,
                    email_data TEXT,
                    ml_prediction TEXT,
                    risk_analysis TEXT,
                    full_result TEXT
                )
            """)
            
            # Statistics table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS daily_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date DATE UNIQUE,
                    total_emails INTEGER DEFAULT 0,
                    phishing_count INTEGER DEFAULT 0,
                    spam_count INTEGER DEFAULT 0,
                    legitimate_count INTEGER DEFAULT 0,
                    avg_processing_time REAL DEFAULT 0,
                    detection_rate REAL DEFAULT 0
                )
            """)
            
            # Alerts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    alert_type TEXT,
                    email_id INTEGER,
                    message TEXT,
                    sent_successfully BOOLEAN,
                    FOREIGN KEY (email_id) REFERENCES email_analysis (id)
                )
            """)
            
            # Configuration table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS configuration (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_email_analysis_timestamp ON email_analysis(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_email_analysis_sender ON email_analysis(sender)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_email_analysis_type ON email_analysis(email_type)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
            
            conn.commit()
            logger.info("Database initialized successfully")
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections"""
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row  # Enable dictionary-like access
        try:
            yield conn
        except Exception as e:
            conn.rollback()
            logger.error(f"Database error: {e}")
            raise
        finally:
            conn.close()
    
    def save_email_analysis(self, result: Dict[str, Any]) -> int:
        """Save email analysis result to database"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT INTO email_analysis (
                        sender, subject, email_type, risk_level, risk_score,
                        ml_confidence, processing_time, email_data,
                        ml_prediction, risk_analysis, full_result
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    result['email_data'].get('sender', ''),
                    result['email_data'].get('subject', ''),
                    result.get('email_type', ''),
                    result.get('risk_level', ''),
                    result.get('final_risk_score', 0),
                    result['ml_prediction'].get('confidence', 0),
                    result.get('processing_time', 0),
                    json.dumps(result['email_data']),
                    json.dumps(result['ml_prediction']),
                    json.dumps(result['risk_analysis']),
                    json.dumps(result)
                ))
                
                email_id = cursor.lastrowid
                conn.commit()
                
                logger.info(f"Saved email analysis with ID: {email_id}")
                return email_id
                
        except Exception as e:
            logger.error(f"Error saving email analysis: {e}")
            raise
    
    def get_email_analysis(self, email_id: int) -> Optional[Dict[str, Any]]:
        """Get email analysis by ID"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("SELECT * FROM email_analysis WHERE id = ?", (email_id,))
                row = cursor.fetchone()
                
                if row:
                    return dict(row)
                return None
                
        except Exception as e:
            logger.error(f"Error getting email analysis: {e}")
            return None
    
    def get_recent_emails(self, limit: int = 100, email_type: str = None) -> List[Dict[str, Any]]:
        """Get recent email analyses"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                query = "SELECT * FROM email_analysis"
                params = []
                
                if email_type:
                    query += " WHERE email_type = ?"
                    params.append(email_type)
                
                query += " ORDER BY timestamp DESC LIMIT ?"
                params.append(limit)
                
                cursor.execute(query, params)
                rows = cursor.fetchall()
                
                return [dict(row) for row in rows]
                
        except Exception as e:
            logger.error(f"Error getting recent emails: {e}")
            return []
    
    def get_statistics(self, days: int = 7) -> Dict[str, Any]:
        """Get statistics for the last N days"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get date range
                start_date = datetime.now() - timedelta(days=days)
                
                # Overall statistics
                cursor.execute("""
                    SELECT 
                        COUNT(*) as total_emails,
                        SUM(CASE WHEN email_type = 'PHISHING' THEN 1 ELSE 0 END) as phishing_count,
                        SUM(CASE WHEN email_type = 'SPAM' THEN 1 ELSE 0 END) as spam_count,
                        SUM(CASE WHEN email_type = 'LEGITIMATE' THEN 1 ELSE 0 END) as legitimate_count,
                        AVG(processing_time) as avg_processing_time
                    FROM email_analysis 
                    WHERE timestamp >= ?
                """, (start_date,))
                
                stats_row = cursor.fetchone()
                
                if not stats_row or stats_row['total_emails'] == 0:
                    return {
                        'total_emails': 0,
                        'phishing_count': 0,
                        'spam_count': 0,
                        'legitimate_count': 0,
                        'detection_rate': 0,
                        'phishing_rate': 0,
                        'avg_processing_time': 0
                    }
                
                stats = dict(stats_row)
                
                # Calculate rates
                stats['detection_rate'] = (stats['phishing_count'] + stats['spam_count']) / stats['total_emails']
                stats['phishing_rate'] = stats['phishing_count'] / stats['total_emails']
                
                # Daily breakdown
                cursor.execute("""
                    SELECT 
                        DATE(timestamp) as date,
                        COUNT(*) as total,
                        SUM(CASE WHEN email_type = 'PHISHING' THEN 1 ELSE 0 END) as phishing,
                        SUM(CASE WHEN email_type = 'SPAM' THEN 1 ELSE 0 END) as spam,
                        SUM(CASE WHEN email_type = 'LEGITIMATE' THEN 1 ELSE 0 END) as legitimate
                    FROM email_analysis 
                    WHERE timestamp >= ?
                    GROUP BY DATE(timestamp)
                    ORDER BY date DESC
                """, (start_date,))
                
                daily_stats = [dict(row) for row in cursor.fetchall()]
                stats['daily_breakdown'] = daily_stats
                
                # Top senders
                cursor.execute("""
                    SELECT sender, COUNT(*) as count
                    FROM email_analysis 
                    WHERE timestamp >= ? AND sender != ''
                    GROUP BY sender
                    ORDER BY count DESC
                    LIMIT 10
                """, (start_date,))
                
                top_senders = [dict(row) for row in cursor.fetchall()]
                stats['top_senders'] = top_senders
                
                return stats
                
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {}
    
    def save_alert(self, alert_type: str, email_id: int, message: str, sent_successfully: bool):
        """Save alert information"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT INTO alerts (alert_type, email_id, message, sent_successfully)
                    VALUES (?, ?, ?, ?)
                """, (alert_type, email_id, message, sent_successfully))
                
                conn.commit()
                logger.info(f"Saved alert: {alert_type} for email ID: {email_id}")
                
        except Exception as e:
            logger.error(f"Error saving alert: {e}")
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT a.*, e.sender, e.subject
                    FROM alerts a
                    LEFT JOIN email_analysis e ON a.email_id = e.id
                    ORDER BY a.timestamp DESC
                    LIMIT ?
                """, (limit,))
                
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
                
        except Exception as e:
            logger.error(f"Error getting recent alerts: {e}")
            return []
    
    def save_configuration(self, key: str, value: str):
        """Save configuration value"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT OR REPLACE INTO configuration (key, value, updated_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                """, (key, value))
                
                conn.commit()
                logger.info(f"Saved configuration: {key}")
                
        except Exception as e:
            logger.error(f"Error saving configuration: {e}")
    
    def get_configuration(self, key: str) -> Optional[str]:
        """Get configuration value"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute("SELECT value FROM configuration WHERE key = ?", (key,))
                row = cursor.fetchone()
                
                return row['value'] if row else None
                
        except Exception as e:
            logger.error(f"Error getting configuration: {e}")
            return None
    
    def cleanup_old_data(self, days: int = 30):
        """Clean up old data to prevent database bloat"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cutoff_date = datetime.now() - timedelta(days=days)
                
                # Delete old email analyses
                cursor.execute("DELETE FROM email_analysis WHERE timestamp < ?", (cutoff_date,))
                email_deleted = cursor.rowcount
                
                # Delete old alerts
                cursor.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff_date,))
                alerts_deleted = cursor.rowcount
                
                conn.commit()
                
                logger.info(f"Cleaned up {email_deleted} old email records and {alerts_deleted} old alerts")
                
        except Exception as e:
            logger.error(f"Error cleaning up old data: {e}")
    
    def export_data(self, start_date: datetime = None, end_date: datetime = None) -> List[Dict[str, Any]]:
        """Export data for analysis"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                query = "SELECT * FROM email_analysis WHERE 1=1"
                params = []
                
                if start_date:
                    query += " AND timestamp >= ?"
                    params.append(start_date)
                
                if end_date:
                    query += " AND timestamp <= ?"
                    params.append(end_date)
                
                query += " ORDER BY timestamp DESC"
                
                cursor.execute(query, params)
                rows = cursor.fetchall()
                
                return [dict(row) for row in rows]
                
        except Exception as e:
            logger.error(f"Error exporting data: {e}")
            return []

if __name__ == "__main__":
    # Test the database
    db = DatabaseManager("test_phishing_detector.db")
    
    # Test saving and retrieving data
    test_result = {
        'email_data': {
            'sender': 'test@example.com',
            'subject': 'Test Email',
            'body': 'This is a test email'
        },
        'email_type': 'LEGITIMATE',
        'risk_level': 'LOW',
        'final_risk_score': 2,
        'ml_prediction': {'is_phishing': False, 'confidence': 0.1},
        'risk_analysis': {'total_score': 2, 'risk_level': 'LOW'},
        'processing_time': 0.5
    }
    
    email_id = db.save_email_analysis(test_result)
    print(f"Saved email with ID: {email_id}")
    
    # Retrieve the email
    retrieved = db.get_email_analysis(email_id)
    print(f"Retrieved email: {retrieved['sender']} - {retrieved['subject']}")
    
    # Get statistics
    stats = db.get_statistics(days=7)
    print(f"Statistics: {stats}")
    
    # Clean up test database
    os.remove("test_phishing_detector.db")
    print("Test database cleaned up")
