import requests
import re
import difflib
import json
import logging
from urllib.parse import urlparse, unquote
from datetime import datetime
import whois
from typing import Dict, List, Any, Optional
from config import Config

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class URLAnalyzer:
    def __init__(self):
        self.virustotal_api_key = Config.VIRUSTOTAL_API_KEY
        self.google_safe_browsing_api_key = Config.GOOGLE_SAFE_BROWSING_API_KEY
        
        # Known legitimate domains
        self.legitimate_domains = [
            "paypal.com", "amazon.com", "microsoft.com", "apple.com",
            "google.com", "facebook.com", "instagram.com", "twitter.com",
            "linkedin.com", "netflix.com", "spotify.com", "dropbox.com",
            "github.com", "stackoverflow.com", "youtube.com", "wikipedia.org"
        ]
        
        # Suspicious TLDs
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.cc', '.biz', '.info']
        
        # URL shorteners
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'short.link', 't.co', 'goo.gl',
            'bit.do', 'mcaf.ee', 'ow.ly', 'is.gd', 'buff.ly'
        ]
    
    def extract_urls(self, text: str) -> List[str]:
        """Extract all URLs from text"""
        # URL regex pattern
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        
        urls = re.findall(url_pattern, text)
        
        # Clean and deduplicate URLs
        cleaned_urls = []
        seen_urls = set()
        
        for url in urls:
            # Remove trailing punctuation
            url = url.rstrip('.,!?;:')
            
            if url not in seen_urls:
                cleaned_urls.append(url)
                seen_urls.add(url)
        
        return cleaned_urls
    
    def analyze_url(self, url: str) -> Dict[str, Any]:
        """Comprehensive URL analysis"""
        try:
            result = {
                'url': url,
                'is_suspicious': False,
                'risk_score': 0,
                'risk_factors': [],
                'domain_info': None,
                'virustotal_result': None,
                'safe_browsing_result': None
            }
            
            # Parse URL
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Basic URL analysis
            basic_score, basic_factors = self.basic_url_analysis(url, parsed, domain)
            result['risk_score'] += basic_score
            result['risk_factors'].extend(basic_factors)
            
            # Domain analysis
            domain_score, domain_factors, domain_info = self.domain_analysis(domain)
            result['risk_score'] += domain_score
            result['risk_factors'].extend(domain_factors)
            result['domain_info'] = domain_info
            
            # URL shortener analysis
            if self.is_url_shortener(domain):
                expanded_url = self.expand_short_url(url)
                if expanded_url and expanded_url != url:
                    # Analyze the expanded URL
                    expanded_result = self.analyze_url(expanded_url)
                    result['expanded_url'] = expanded_url
                    result['expanded_analysis'] = expanded_result
                    result['risk_score'] += expanded_result['risk_score']
                    result['risk_factors'].append(f"URL shortener redirects to suspicious URL (+{expanded_result['risk_score']})")
            
            # Third-party API checks
            if self.virustotal_api_key:
                vt_result = self.check_virustotal(url)
                result['virustotal_result'] = vt_result
                if vt_result.get('malicious', 0) > 0:
                    result['risk_score'] += 10
                    result['risk_factors'].append(f"VirusTotal detected {vt_result['malicious']} malicious engines")
            
            if self.google_safe_browsing_api_key:
                sb_result = self.check_safe_browsing(url)
                result['safe_browsing_result'] = sb_result
                if sb_result.get('threat_type'):
                    result['risk_score'] += 8
                    result['risk_factors'].append(f"Google Safe Browsing detected: {sb_result['threat_type']}")
            
            # Determine if suspicious
            result['is_suspicious'] = result['risk_score'] >= 5
            
            return result
            
        except Exception as e:
            logger.error(f"Error analyzing URL {url}: {e}")
            return {
                'url': url,
                'is_suspicious': True,
                'risk_score': 5,
                'risk_factors': [f"URL analysis failed: {str(e)}"],
                'error': str(e)
            }
    
    def basic_url_analysis(self, url: str, parsed, domain: str) -> tuple:
        """Basic URL structure analysis"""
        score = 0
        factors = []
        
        # Check for HTTPS
        if not url.startswith('https://'):
            score += 2
            factors.append("Non-HTTPS URL (+2)")
        
        # Check for IP address
        ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
        if re.match(ip_pattern, domain):
            score += 5
            factors.append(f"IP address used as URL: {domain} (+5)")
        
        # Check URL length
        if len(url) > 100:
            score += 1
            factors.append(f"Unusually long URL: {len(url)} characters (+1)")
        
        # Check for suspicious characters
        suspicious_chars = ['@', '%', '$', ';', '_', '..']
        for char in suspicious_chars:
            if char in url:
                score += 1
                factors.append(f"Suspicious character in URL: '{char}' (+1)")
        
        # Check for port numbers
        if ':' in domain and not domain.endswith(':80') and not domain.endswith(':443'):
            score += 2
            factors.append(f"Non-standard port in domain: {domain} (+2)")
        
        # Check for multiple subdomains
        subdomain_count = domain.count('.')
        if subdomain_count > 3:
            score += 1
            factors.append(f"Multiple subdomains: {subdomain_count} (+1)")
        
        return score, factors
    
    def domain_analysis(self, domain: str) -> tuple:
        """Analyze domain for suspicious patterns"""
        score = 0
        factors = []
        domain_info = None
        
        # Check for domain similarity to legitimate domains
        for legit_domain in self.legitimate_domains:
            similarity = difflib.SequenceMatcher(None, domain, legit_domain).ratio()
            if 0.7 < similarity < 1.0 and domain != legit_domain:
                score += 4
                factors.append(f"Domain similar to {legit_domain}: {domain} (+4)")
        
        # Check for suspicious TLDs
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                score += 2
                factors.append(f"Suspicious TLD: {tld} (+2)")
        
        # Check for domain registration patterns
        if re.search(r'\d{4}', domain):  # Contains 4 digits
            score += 1
            factors.append("Domain contains numbers (+1)")
        
        # Check WHOIS information
        try:
            domain_info = whois.whois(domain)
            if domain_info:
                # Check domain age
                if domain_info.creation_date:
                    creation_date = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
                    if creation_date:
                        domain_age = (datetime.now() - creation_date).days
                        if domain_age < 30:
                            score += 3
                            factors.append(f"Recently registered domain: {domain_age} days old (+3)")
                        elif domain_age < 90:
                            score += 1
                            factors.append(f"New domain: {domain_age} days old (+1)")
                
                # Check registrar
                if domain_info.registrar:
                    registrar = domain_info.registrar.lower() if isinstance(domain_info.registrar, str) else str(domain_info.registrar[0]).lower()
                    suspicious_registrars = ['namecheap', 'godaddy', 'register.com']
                    if any(sus_reg in registrar for sus_reg in suspicious_registrars):
                        score += 1
                        factors.append(f"Domain registered with common registrar: {domain_info.registrar} (+1)")
                
        except Exception as e:
            factors.append(f"WHOIS lookup failed: {str(e)}")
        
        return score, factors, domain_info
    
    def is_url_shortener(self, domain: str) -> bool:
        """Check if domain is a URL shortener"""
        return any(shortener in domain for shortener in self.url_shorteners)
    
    def expand_short_url(self, short_url: str) -> Optional[str]:
        """Expand shortened URL to get final destination"""
        try:
            # Follow redirects
            response = requests.head(short_url, allow_redirects=True, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
            return response.url if response.url != short_url else None
        except Exception as e:
            logger.error(f"Error expanding short URL {short_url}: {e}")
            return None
    
    def check_virustotal(self, url: str) -> Dict[str, Any]:
        """Check URL against VirusTotal API"""
        try:
            endpoint = "https://www.virustotal.com/vtapi/v2/url/report"
            params = {
                'apikey': self.virustotal_api_key,
                'resource': url
            }
            
            response = requests.get(endpoint, params=params, timeout=10)
            response.raise_for_status()
            
            result = response.json()
            
            return {
                'scan_date': result.get('scan_date'),
                'positives': result.get('positives', 0),
                'total': result.get('total', 0),
                'malicious': result.get('positives', 0),
                'permalink': result.get('permalink'),
                'scans': result.get('scans', {})
            }
            
        except Exception as e:
            logger.error(f"VirusTotal API error: {e}")
            return {'error': str(e)}
    
    def check_safe_browsing(self, url: str) -> Dict[str, Any]:
        """Check URL against Google Safe Browsing API"""
        try:
            endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            
            payload = {
                "client": {
                    "clientId": "phishing-detector",
                    "clientVersion": "1.0.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION", "CSD_WHITELIST"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            params = {'key': self.google_safe_browsing_api_key}
            
            response = requests.post(endpoint, json=payload, params=params, timeout=10)
            response.raise_for_status()
            
            result = response.json()
            
            if result.get('matches'):
                match = result['matches'][0]
                return {
                    'threat_type': match.get('threatType'),
                    'platform_type': match.get('platformType'),
                    'threat_entry_type': match.get('threatEntryType')
                }
            else:
                return {'safe': True}
                
        except Exception as e:
            logger.error(f"Google Safe Browsing API error: {e}")
            return {'error': str(e)}
    
    def analyze_text_urls(self, text: str) -> List[Dict[str, Any]]:
        """Extract and analyze all URLs from text"""
        urls = self.extract_urls(text)
        results = []
        
        for url in urls:
            analysis = self.analyze_url(url)
            results.append(analysis)
        
        return results
    
    def get_url_summary(self, text: str) -> Dict[str, Any]:
        """Get summary of URL analysis for text"""
        url_analyses = self.analyze_text_urls(text)
        
        if not url_analyses:
            return {
                'urls_found': 0,
                'suspicious_urls': 0,
                'total_risk_score': 0,
                'high_risk_urls': []
            }
        
        suspicious_count = sum(1 for analysis in url_analyses if analysis['is_suspicious'])
        total_risk = sum(analysis['risk_score'] for analysis in url_analyses)
        high_risk_urls = [analysis for analysis in url_analyses if analysis['risk_score'] >= 8]
        
        return {
            'urls_found': len(url_analyses),
            'suspicious_urls': suspicious_count,
            'total_risk_score': total_risk,
            'high_risk_urls': high_risk_urls,
            'detailed_analysis': url_analyses
        }

if __name__ == "__main__":
    # Test the URL analyzer
    analyzer = URLAnalyzer()
    
    test_text = """
    Please click here to verify your account: http://paypa1-security.com/verify
    Also check this link: https://bit.ly/3xY7Z9
    And this legitimate link: https://www.paypal.com
    """
    
    print("Testing URL Analyzer...")
    print("=" * 50)
    
    summary = analyzer.get_url_summary(test_text)
    
    print(f"URLs found: {summary['urls_found']}")
    print(f"Suspicious URLs: {summary['suspicious_urls']}")
    print(f"Total risk score: {summary['total_risk_score']}")
    print(f"High risk URLs: {len(summary['high_risk_urls'])}")
    
    print("\nDetailed Analysis:")
    for analysis in summary['detailed_analysis']:
        print(f"\nURL: {analysis['url']}")
        print(f"Suspicious: {analysis['is_suspicious']}")
        print(f"Risk Score: {analysis['risk_score']}")
        print("Risk Factors:")
        for factor in analysis['risk_factors']:
            print(f"  - {factor}")
