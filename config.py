import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Email Configuration
    EMAIL_HOST = os.getenv("EMAIL_HOST", "imap.gmail.com")
    EMAIL_PORT = int(os.getenv("EMAIL_PORT", "993"))
    EMAIL_USER = os.getenv("EMAIL_USER")
    EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
    
    # Telegram Configuration
    TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
    TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
    
    # Database Configuration
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///phishing_detector.db")
    
    # Redis Configuration
    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
    
    # API Keys
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
    GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    
    # Model Configuration
    MODEL_PATH = os.getenv("MODEL_PATH", "models/phishing_model.pkl")
    VECTORIZER_PATH = os.getenv("VECTORIZER_PATH", "models/vectorizer.pkl")
    
    # Risk Scoring
    RISK_THRESHOLD = 3
    HIGH_RISK_THRESHOLD = 5
    
    # Keywords for phishing detection
    PHISHING_KEYWORDS = [
        "urgent", "verify", "account", "password", "click", "immediately",
        "suspended", "security", "update", "confirm", "login", "bank",
        "paypal", "amazon", "microsoft", "apple", "google", "facebook",
        "limited", "offer", "winner", "congratulations", "claim", "prize"
    ]
    
    # Suspicious domains
    SUSPICIOUS_DOMAINS = [
        "bit.ly", "tinyurl.com", "short.link", "t.co", "goo.gl"
    ]
