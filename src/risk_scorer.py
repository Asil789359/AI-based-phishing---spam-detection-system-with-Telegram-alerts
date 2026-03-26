import re
import difflib
from urllib.parse import urlparse
import whois
from datetime import datetime
from config import Config

class RiskScorer:
    def __init__(self):
        self.phishing_keywords = Config.PHISHING_KEYWORDS
        self.suspicious_domains = Config.SUSPICIOUS_DOMAINS
        self.legitimate_domains = [
            "paypal.com", "amazon.com", "microsoft.com", "apple.com",
            "google.com", "facebook.com", "instagram.com", "twitter.com",
            "linkedin.com", "netflix.com", "spotify.com", "dropbox.com"
        ]
    
    def calculate_risk_score(self, email_text, sender=None, subject=None):
        """Calculate comprehensive risk score for email"""
        score = 0
        risk_factors = []
        
        # Keyword analysis
        keyword_score, keyword_factors = self.analyze_keywords(email_text)
        score += keyword_score
        risk_factors.extend(keyword_factors)
        
        # URL analysis
        url_score, url_factors = self.analyze_urls(email_text)
        score += url_score
        risk_factors.extend(url_factors)
        
        # Sender analysis
        if sender:
            sender_score, sender_factors = self.analyze_sender(sender)
            score += sender_score
            risk_factors.extend(sender_factors)
        
        # Subject analysis
        if subject:
            subject_score, subject_factors = self.analyze_subject(subject)
            score += subject_score
            risk_factors.extend(subject_factors)
        
        # Language analysis
        language_score, language_factors = self.analyze_language_patterns(email_text)
        score += language_score
        risk_factors.extend(language_factors)
        
        # Urgency indicators
        urgency_score, urgency_factors = self.analyze_urgency(email_text)
        score += urgency_score
        risk_factors.extend(urgency_factors)
        
        return {
            'total_score': score,
            'risk_level': self.get_risk_level(score),
            'risk_factors': risk_factors,
            'is_high_risk': score >= Config.HIGH_RISK_THRESHOLD,
            'is_medium_risk': Config.RISK_THRESHOLD <= score < Config.HIGH_RISK_THRESHOLD
        }
    
    def analyze_keywords(self, text):
        """Analyze phishing keywords in text"""
        score = 0
        factors = []
        text_lower = text.lower()
        
        for keyword in self.phishing_keywords:
            count = text_lower.count(keyword)
            if count > 0:
                keyword_score = count * 2
                score += keyword_score
                factors.append(f"Keyword '{keyword}' found {count} time(s) (+{keyword_score})")
        
        return score, factors
    
    def analyze_urls(self, text):
        """Analyze URLs in email text"""
        score = 0
        factors = []
        
        # Extract URLs
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        urls = re.findall(url_pattern, text)
        
        for url in urls:
            url_score, url_factors = self.analyze_single_url(url)
            score += url_score
            factors.extend(url_factors)
        
        # Check for URL shorteners
        for short_domain in self.suspicious_domains:
            if short_domain in text.lower():
                score += 3
                factors.append(f"Suspicious URL shortener detected: {short_domain} (+3)")
        
        return score, factors
    
    def analyze_single_url(self, url):
        """Analyze a single URL for suspicious indicators"""
        score = 0
        factors = []
        
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Check for IP addresses instead of domain names
            ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
            if re.match(ip_pattern, domain):
                score += 5
                factors.append(f"IP address used as URL: {domain} (+5)")
            
            # Check for domain similarity to legitimate domains
            for legit_domain in self.legitimate_domains:
                similarity = difflib.SequenceMatcher(None, domain, legit_domain).ratio()
                if 0.7 < similarity < 1.0 and domain != legit_domain:
                    score += 4
                    factors.append(f"Domain similar to {legit_domain}: {domain} (+4)")
            
            # Check for suspicious TLDs
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.cc']
            if any(domain.endswith(tld) for tld in suspicious_tlds):
                score += 2
                factors.append(f"Suspicious TLD in domain: {domain} (+2)")
            
            # Check for HTTPS
            if not url.startswith('https://'):
                score += 1
                factors.append(f"Non-HTTPS URL: {url} (+1)")
            
            # Check domain age (if WHOIS available)
            try:
                domain_info = whois.whois(domain)
                if domain_info.creation_date:
                    domain_age = (datetime.now() - domain_info.creation_date[0]).days
                    if domain_age < 30:
                        score += 3
                        factors.append(f"Recently registered domain: {domain} ({domain_age} days old) (+3)")
            except:
                pass  # WHOIS lookup failed
                
        except Exception as e:
            factors.append(f"URL analysis failed for {url}: {str(e)}")
        
        return score, factors
    
    def analyze_sender(self, sender):
        """Analyze email sender for suspicious patterns"""
        score = 0
        factors = []
        sender_lower = sender.lower()
        
        # Check for suspicious sender patterns
        suspicious_patterns = [
            r'noreply@', r'support@', r'security@', r'admin@',
            r'update@', r'verify@', r'alert@', r'notification@'
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, sender_lower):
                score += 1
                factors.append(f"Suspicious sender pattern: {pattern} (+1)")
        
        # Check for mismatched domains
        if '@' in sender:
            domain = sender.split('@')[1].lower()
            if any(legit in domain for legit in self.legitimate_domains):
                # Check if it's actually from the legitimate domain or a lookalike
                for legit_domain in self.legitimate_domains:
                    if legit_domain in domain and domain != legit_domain:
                        similarity = difflib.SequenceMatcher(None, domain, legit_domain).ratio()
                        if 0.7 < similarity < 1.0:
                            score += 4
                            factors.append(f"Sender domain impersonating {legit_domain}: {domain} (+4)")
        
        return score, factors
    
    def analyze_subject(self, subject):
        """Analyze email subject for suspicious patterns"""
        score = 0
        factors = []
        subject_lower = subject.lower()
        
        # Check for urgent language
        urgent_words = ['urgent', 'immediate', 'asap', 'critical', 'alert', 'warning']
        for word in urgent_words:
            if word in subject_lower:
                score += 2
                factors.append(f"Urgent language in subject: '{word}' (+2)")
        
        # Check for all caps (shouting)
        if subject.isupper():
            score += 1
            factors.append("Subject in all caps (+1)")
        
        # Check for excessive punctuation
        if subject.count('!') > 2 or subject.count('?') > 2:
            score += 1
            factors.append("Excessive punctuation in subject (+1)")
        
        return score, factors
    
    def analyze_language_patterns(self, text):
        """Analyze text for suspicious language patterns"""
        score = 0
        factors = []
        
        # Check for grammar/spelling errors (basic heuristic)
        common_misspellings = {
            'verfiy': 'verify', 'acount': 'account', 'securty': 'security',
            'immediatly': 'immediately', 'suspention': 'suspension'
        }
        
        for misspelling, correct in common_misspellings.items():
            if misspelling in text.lower():
                score += 2
                factors.append(f"Potential misspelling detected: {misspelling} (should be {correct}) (+2)")
        
        # Check for excessive capitalization
        caps_ratio = sum(1 for c in text if c.isupper()) / len(text) if len(text) > 0 else 0
        if caps_ratio > 0.3:
            score += 1
            factors.append(f"Excessive capitalization: {caps_ratio:.1%} (+1)")
        
        return score, factors
    
    def analyze_urgency(self, text):
        """Analyze urgency indicators in text"""
        score = 0
        factors = []
        text_lower = text.lower()
        
        urgency_phrases = [
            'act now', 'limited time', 'offer expires', 'immediate action',
            'account will be', 'will be suspended', 'will be closed',
            'within 24 hours', 'today only', 'don\'t wait'
        ]
        
        for phrase in urgency_phrases:
            if phrase in text_lower:
                score += 2
                factors.append(f"Urgency phrase detected: '{phrase}' (+2)")
        
        return score, factors
    
    def get_risk_level(self, score):
        """Determine risk level based on score"""
        if score >= Config.HIGH_RISK_THRESHOLD:
            return "HIGH"
        elif score >= Config.RISK_THRESHOLD:
            return "MEDIUM"
        else:
            return "LOW"

if __name__ == "__main__":
    # Test the risk scorer
    scorer = RiskScorer()
    
    test_email = """
    URGENT: Verify your PayPal account immediately!
    
    Your account will be suspended within 24 hours unless you click here:
    http://paypa1-security.com/verify
    
    Act now to avoid account closure!
    """
    
    result = scorer.calculate_risk_score(
        test_email,
        sender="security@paypa1-security.com",
        subject="URGENT: Account Verification Required"
    )
    
    print(f"Risk Score: {result['total_score']}")
    print(f"Risk Level: {result['risk_level']}")
    print("Risk Factors:")
    for factor in result['risk_factors']:
        print(f"  - {factor}")
