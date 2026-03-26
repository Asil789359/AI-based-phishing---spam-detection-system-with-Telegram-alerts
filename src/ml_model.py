import pickle
import os
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import re
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize

nltk.download('stopwords')
nltk.download('punkt')

class PhishingDetector:
    def __init__(self, model_path=None, vectorizer_path=None):
        self.model_path = model_path or "models/phishing_model.pkl"
        self.vectorizer_path = vectorizer_path or "models/vectorizer.pkl"
        self.model = None
        self.vectorizer = None
        self.stop_words = set(stopwords.words('english'))
        
    def preprocess_text(self, text):
        """Preprocess text for ML model"""
        text = text.lower()
        text = re.sub(r'[^\w\s]', '', text)
        tokens = word_tokenize(text)
        tokens = [word for word in tokens if word not in self.stop_words]
        return ' '.join(tokens)
    
    def train_model(self, emails, labels):
        """Train the phishing detection model"""
        # Preprocess emails
        processed_emails = [self.preprocess_text(email) for email in emails]
        
        # Create TF-IDF vectorizer
        self.vectorizer = TfidfVectorizer(max_features=5000, ngram_range=(1, 2))
        X = self.vectorizer.fit_transform(processed_emails)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, labels, test_size=0.2, random_state=42, stratify=labels
        )
        
        # Train Random Forest model
        self.model = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            max_depth=10,
            min_samples_split=5
        )
        self.model.fit(X_train, y_train)
        
        # Evaluate model
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        report = classification_report(y_test, y_pred)
        
        print(f"Model Accuracy: {accuracy:.4f}")
        print("Classification Report:")
        print(report)
        
        # Save model and vectorizer
        self.save_model()
        
        return accuracy, report
    
    def predict(self, email_text):
        """Predict if email is phishing/spam"""
        if self.model is None or self.vectorizer is None:
            self.load_model()
        
        processed_text = self.preprocess_text(email_text)
        X = self.vectorizer.transform([processed_text])
        
        prediction = self.model.predict(X)[0]
        probability = self.model.predict_proba(X)[0]
        
        return {
            'is_phishing': bool(prediction),
            'confidence': float(max(probability)),
            'phishing_probability': float(probability[1]) if len(probability) > 1 else 0.0
        }
    
    def save_model(self):
        """Save model and vectorizer to disk"""
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.vectorizer_path), exist_ok=True)
        
        with open(self.model_path, 'wb') as f:
            pickle.dump(self.model, f)
        
        with open(self.vectorizer_path, 'wb') as f:
            pickle.dump(self.vectorizer, f)
        
        print(f"Model saved to {self.model_path}")
        print(f"Vectorizer saved to {self.vectorizer_path}")
    
    def load_model(self):
        """Load model and vectorizer from disk"""
        try:
            with open(self.model_path, 'rb') as f:
                self.model = pickle.load(f)
            
            with open(self.vectorizer_path, 'rb') as f:
                self.vectorizer = pickle.load(f)
            
            print("Model and vectorizer loaded successfully")
        except FileNotFoundError:
            print("Model files not found. Please train the model first.")
            raise

def create_training_data():
    """Create sample training data for demonstration"""
    phishing_emails = [
        "Verify your bank account immediately or it will be suspended",
        "Click here to reset your password urgently",
        "Your account has been compromised, please verify now",
        "Limited time offer! Claim your prize worth $1000",
        "Congratulations! You have won a lottery, click to claim",
        "Security alert: Update your payment information",
        "Your PayPal account will be closed unless you act now",
        "Urgent: Confirm your identity to avoid account suspension",
        "Microsoft security breach: Update your credentials",
        "Amazon order cancelled - verify your payment method"
    ]
    
    legitimate_emails = [
        "Meeting at 3 PM in conference room B",
        "Project update attached for your review",
        "Please find the quarterly report attached",
        "Team lunch next Friday at 12 PM",
        "Weekly newsletter: Company updates and news",
        "Your order has been shipped successfully",
        "Thank you for your purchase, here's your receipt",
        "Board meeting scheduled for next Monday",
        "Vacation request approved for next week",
        "New software update available for download"
    ]
    
    emails = phishing_emails + legitimate_emails
    labels = [1] * len(phishing_emails) + [0] * len(legitimate_emails)
    
    return emails, labels

if __name__ == "__main__":
    # Create and train the model
    detector = PhishingDetector()
    
    # Get training data
    emails, labels = create_training_data()
    
    # Train the model
    accuracy, report = detector.train_model(emails, labels)
    
    # Test with sample emails
    test_emails = [
        "Urgent: Verify your account now or it will be suspended",
        "Team meeting scheduled for tomorrow at 2 PM"
    ]
    
    for email in test_emails:
        result = detector.predict(email)
        print(f"\nEmail: {email}")
        print(f"Is Phishing: {result['is_phishing']}")
        print(f"Confidence: {result['confidence']:.4f}")
        print(f"Phishing Probability: {result['phishing_probability']:.4f}")
