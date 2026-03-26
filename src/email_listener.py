import imaplib
import email
from email.header import decode_header
import ssl
import logging
import time
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from config import Config

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class EmailListener:
    def __init__(self, email_host: str = None, email_port: int = None, 
                 email_user: str = None, email_password: str = None):
        self.email_host = email_host or Config.EMAIL_HOST
        self.email_port = email_port or Config.EMAIL_PORT
        self.email_user = email_user or Config.EMAIL_USER
        self.email_password = email_password or Config.EMAIL_PASSWORD
        
        self.mail = None
        self.connection_attempts = 0
        self.max_attempts = 3
        
    def connect(self) -> bool:
        """Connect to email server"""
        try:
            # Create SSL context
            context = ssl.create_default_context()
            
            # Connect to IMAP server
            self.mail = imaplib.IMAP4_SSL(self.email_host, self.email_port, ssl_context=context)
            
            # Login
            self.mail.login(self.email_user, self.email_password)
            
            logger.info(f"Successfully connected to {self.email_host}")
            self.connection_attempts = 0
            return True
            
        except imaplib.IMAP4.error as e:
            logger.error(f"IMAP error: {e}")
            self.connection_attempts += 1
            return False
        except Exception as e:
            logger.error(f"Error connecting to email server: {e}")
            self.connection_attempts += 1
            return False
    
    def disconnect(self):
        """Disconnect from email server"""
        try:
            if self.mail:
                self.mail.close()
                self.mail.logout()
                self.mail = None
                logger.info("Disconnected from email server")
        except Exception as e:
            logger.error(f"Error disconnecting from email server: {e}")
    
    def select_folder(self, folder: str = "INBOX") -> bool:
        """Select email folder"""
        try:
            if not self.mail:
                if not self.connect():
                    return False
            
            status, messages = self.mail.select(folder)
            if status == 'OK':
                logger.info(f"Selected folder: {folder}")
                return True
            else:
                logger.error(f"Failed to select folder {folder}")
                return False
                
        except Exception as e:
            logger.error(f"Error selecting folder: {e}")
            return False
    
    def fetch_unseen_emails(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Fetch unseen emails from inbox"""
        emails = []
        
        try:
            if not self.mail:
                if not self.connect():
                    return emails
            
            if not self.select_folder():
                return emails
            
            # Search for unseen emails
            status, messages = self.mail.search(None, "UNSEEN")
            
            if status != 'OK':
                logger.error("Failed to search for unseen emails")
                return emails
            
            # Get email IDs
            email_ids = messages[0].split()
            
            # Limit the number of emails to fetch
            email_ids = email_ids[-limit:] if len(email_ids) > limit else email_ids
            
            for email_id in email_ids:
                try:
                    # Fetch email
                    status, msg_data = self.mail.fetch(email_id, "(RFC822)")
                    
                    if status != 'OK':
                        continue
                    
                    # Parse email
                    raw_email = msg_data[0][1]
                    email_message = email.message_from_bytes(raw_email)
                    
                    # Extract email data
                    email_data = self.parse_email(email_message)
                    email_data['uid'] = email_id.decode('utf-8')
                    
                    emails.append(email_data)
                    
                    # Mark email as seen
                    self.mail.store(email_id, '+FLAGS', '\\Seen')
                    
                except Exception as e:
                    logger.error(f"Error processing email {email_id}: {e}")
                    continue
            
            logger.info(f"Fetched {len(emails)} unseen emails")
            
        except Exception as e:
            logger.error(f"Error fetching unseen emails: {e}")
        
        return emails
    
    def parse_email(self, email_message) -> Dict[str, Any]:
        """Parse email message and extract relevant information"""
        email_data = {
            'subject': '',
            'sender': '',
            'recipient': '',
            'date': '',
            'body': '',
            'attachments': [],
            'raw_headers': ''
        }
        
        try:
            # Extract subject
            subject = email_message.get('Subject', '')
            if subject:
                email_data['subject'] = self.decode_header_value(subject)
            
            # Extract sender
            sender = email_message.get('From', '')
            if sender:
                email_data['sender'] = self.decode_header_value(sender)
            
            # Extract recipient
            recipient = email_message.get('To', '')
            if recipient:
                email_data['recipient'] = self.decode_header_value(recipient)
            
            # Extract date
            date = email_message.get('Date', '')
            if date:
                email_data['date'] = date
            
            # Extract body
            email_data['body'] = self.extract_email_body(email_message)
            
            # Extract attachments
            email_data['attachments'] = self.extract_attachments(email_message)
            
            # Extract raw headers for analysis
            email_data['raw_headers'] = self.extract_headers(email_message)
            
        except Exception as e:
            logger.error(f"Error parsing email: {e}")
        
        return email_data
    
    def decode_header_value(self, header_value: str) -> str:
        """Decode email header value"""
        try:
            decoded_parts = decode_header(header_value)
            decoded_value = ""
            
            for part, encoding in decoded_parts:
                if isinstance(part, bytes):
                    if encoding:
                        decoded_value += part.decode(encoding)
                    else:
                        decoded_value += part.decode('utf-8', errors='ignore')
                else:
                    decoded_value += part
            
            return decoded_value
            
        except Exception as e:
            logger.error(f"Error decoding header value: {e}")
            return header_value
    
    def extract_email_body(self, email_message) -> str:
        """Extract email body (text and HTML)"""
        body = ""
        
        try:
            if email_message.is_multipart():
                for part in email_message.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition"))
                    
                    # Skip attachments
                    if "attachment" in content_disposition:
                        continue
                    
                    # Extract text content
                    if content_type == "text/plain":
                        try:
                            payload = part.get_payload(decode=True)
                            if payload:
                                charset = part.get_content_charset() or 'utf-8'
                                body += payload.decode(charset, errors='ignore')
                        except Exception as e:
                            logger.error(f"Error extracting text part: {e}")
                    
                    elif content_type == "text/html":
                        try:
                            payload = part.get_payload(decode=True)
                            if payload:
                                charset = part.get_content_charset() or 'utf-8'
                                html_content = payload.decode(charset, errors='ignore')
                                # For now, just append HTML content
                                # In future, we could parse HTML to extract text
                                body += html_content
                        except Exception as e:
                            logger.error(f"Error extracting HTML part: {e}")
            else:
                # Not multipart - just extract the payload
                try:
                    payload = email_message.get_payload(decode=True)
                    if payload:
                        charset = email_message.get_content_charset() or 'utf-8'
                        body = payload.decode(charset, errors='ignore')
                except Exception as e:
                    logger.error(f"Error extracting email body: {e}")
        
        except Exception as e:
            logger.error(f"Error extracting email body: {e}")
        
        return body
    
    def extract_attachments(self, email_message) -> List[Dict[str, Any]]:
        """Extract attachment information"""
        attachments = []
        
        try:
            for part in email_message.walk():
                content_disposition = str(part.get("Content-Disposition"))
                
                if "attachment" in content_disposition:
                    filename = part.get_filename()
                    if filename:
                        attachment_info = {
                            'filename': self.decode_header_value(filename),
                            'content_type': part.get_content_type(),
                            'size': len(part.get_payload(decode=True) or b'')
                        }
                        attachments.append(attachment_info)
        
        except Exception as e:
            logger.error(f"Error extracting attachments: {e}")
        
        return attachments
    
    def extract_headers(self, email_message) -> str:
        """Extract email headers for analysis"""
        headers = []
        
        try:
            for header, value in email_message.items():
                headers.append(f"{header}: {self.decode_header_value(value)}")
        
        except Exception as e:
            logger.error(f"Error extracting headers: {e}")
        
        return "\n".join(headers)
    
    def mark_email_as_read(self, email_uid: str) -> bool:
        """Mark email as read"""
        try:
            if self.mail:
                self.mail.store(email_uid, '+FLAGS', '\\Seen')
                return True
        except Exception as e:
            logger.error(f"Error marking email as read: {e}")
        return False
    
    def move_email_to_folder(self, email_uid: str, folder: str) -> bool:
        """Move email to specified folder"""
        try:
            if self.mail:
                self.mail.copy(email_uid, folder)
                self.mail.store(email_uid, '+FLAGS', '\\Deleted')
                self.mail.expunge()
                logger.info(f"Moved email {email_uid} to {folder}")
                return True
        except Exception as e:
            logger.error(f"Error moving email to folder: {e}")
        return False
    
    def delete_email(self, email_uid: str) -> bool:
        """Delete email"""
        try:
            if self.mail:
                self.mail.store(email_uid, '+FLAGS', '\\Deleted')
                self.mail.expunge()
                logger.info(f"Deleted email {email_uid}")
                return True
        except Exception as e:
            logger.error(f"Error deleting email: {e}")
        return False
    
    def get_email_count(self, folder: str = "INBOX") -> int:
        """Get number of emails in folder"""
        try:
            if self.select_folder(folder):
                status, messages = self.mail.search(None, "ALL")
                if status == 'OK':
                    email_ids = messages[0].split()
                    return len(email_ids)
        except Exception as e:
            logger.error(f"Error getting email count: {e}")
        return 0
    
    def monitor_emails(self, callback_func, check_interval: int = 60):
        """Continuously monitor emails and process them with callback function"""
        logger.info("Starting email monitoring...")
        
        while True:
            try:
                # Connect if not connected
                if not self.mail:
                    if not self.connect():
                        logger.error("Failed to connect, retrying in 60 seconds...")
                        time.sleep(60)
                        continue
                
                # Fetch unseen emails
                emails = self.fetch_unseen_emails()
                
                # Process each email
                for email_data in emails:
                    try:
                        callback_func(email_data)
                    except Exception as e:
                        logger.error(f"Error processing email with callback: {e}")
                
                # Wait before next check
                time.sleep(check_interval)
                
            except KeyboardInterrupt:
                logger.info("Email monitoring stopped by user")
                break
            except Exception as e:
                logger.error(f"Error in email monitoring loop: {e}")
                time.sleep(check_interval)
        
        # Cleanup
        self.disconnect()

if __name__ == "__main__":
    # Test the email listener
    def test_callback(email_data):
        print(f"Received email from {email_data['sender']}: {email_data['subject']}")
        print(f"Body preview: {email_data['body'][:100]}...")
        print("-" * 50)
    
    listener = EmailListener()
    
    if listener.connect():
        print("✅ Connected to email server")
        
        # Fetch some emails for testing
        emails = listener.fetch_unseen_emails(limit=5)
        print(f"Found {len(emails)} unseen emails")
        
        for email_data in emails:
            test_callback(email_data)
        
        listener.disconnect()
    else:
        print("❌ Failed to connect to email server")
        print("Please check your email configuration in .env file")
