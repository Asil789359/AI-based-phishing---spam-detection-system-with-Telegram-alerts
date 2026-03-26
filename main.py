#!/usr/bin/env python3
"""
AI-Based Phishing & Spam Detection System with Telegram Alerts
Main entry point for the application
"""

import argparse
import sys
import os
import logging
from pathlib import Path

# Add src directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from main_pipeline import PhishingDetectionPipeline
from config import Config

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/application.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def main():
    parser = argparse.ArgumentParser(
        description="AI-Based Phishing & Spam Detection System"
    )
    
    parser.add_argument(
        '--monitor',
        action='store_true',
        help='Start continuous email monitoring'
    )
    
    parser.add_argument(
        '--test',
        action='store_true',
        help='Run system tests with sample emails'
    )
    
    parser.add_argument(
        '--train',
        action='store_true',
        help='Train the ML model with sample data'
    )
    
    parser.add_argument(
        '--dashboard',
        action='store_true',
        help='Start the Streamlit dashboard'
    )
    
    parser.add_argument(
        '--interval',
        type=int,
        default=60,
        help='Email checking interval in seconds (default: 60)'
    )
    
    parser.add_argument(
        '--single-email',
        type=str,
        help='Analyze a single email text'
    )
    
    parser.add_argument(
        '--sender',
        type=str,
        help='Sender email for single email analysis'
    )
    
    parser.add_argument(
        '--subject',
        type=str,
        help='Subject for single email analysis'
    )
    
    args = parser.parse_args()
    
    # Ensure logs directory exists
    os.makedirs('logs', exist_ok=True)
    
    # Initialize pipeline
    try:
        pipeline = PhishingDetectionPipeline()
        logger.info("Phishing detection pipeline initialized successfully")
    except Exception as e:
        logger.error(f"Failed to initialize pipeline: {e}")
        sys.exit(1)
    
    if args.train:
        logger.info("Training ML model...")
        try:
            pipeline.train_initial_model()
            logger.info("Model training completed successfully")
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            sys.exit(1)
    
    elif args.dashboard:
        logger.info("Starting Streamlit dashboard...")
        try:
            import subprocess
            subprocess.run([
                sys.executable, '-m', 'streamlit', 'run', 'dashboard.py'
            ], check=True)
        except Exception as e:
            logger.error(f"Failed to start dashboard: {e}")
            sys.exit(1)
    
    elif args.test:
        logger.info("Running system tests...")
        run_tests(pipeline)
    
    elif args.single_email:
        logger.info("Analyzing single email...")
        result = pipeline.process_single_email(
            args.single_email,
            args.sender or 'test@example.com',
            args.subject or 'Test Email'
        )
        
        print("\n" + "="*60)
        print("EMAIL ANALYSIS RESULTS")
        print("="*60)
        print(f"Type: {result['email_type']}")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Risk Score: {result['final_risk_score']:.2f}")
        print(f"ML Confidence: {result['ml_prediction']['confidence']:.2f}")
        print(f"Processing Time: {result.get('processing_time', 0):.3f}s")
        
        if result['risk_analysis']['risk_factors']:
            print("\nRisk Factors:")
            for factor in result['risk_analysis']['risk_factors']:
                print(f"  - {factor}")
        
        print("="*60)
    
    elif args.monitor:
        logger.info(f"Starting email monitoring (interval: {args.interval}s)...")
        try:
            pipeline.start_monitoring(check_interval=args.interval)
        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user")
        except Exception as e:
            logger.error(f"Monitoring error: {e}")
            sys.exit(1)
    
    else:
        # Show help if no arguments provided
        parser.print_help()
        print("\nQuick start examples:")
        print("  python main.py --test                    # Run tests")
        print("  python main.py --train                   # Train model")
        print("  python main.py --monitor                  # Start monitoring")
        print("  python main.py --dashboard                # Start dashboard")
        print("  python main.py --single-email 'text'      # Analyze single email")

def run_tests(pipeline):
    """Run system tests with sample emails"""
    
    test_cases = [
        {
            'name': 'Phishing - PayPal Impersonation',
            'text': 'URGENT: Verify your PayPal account immediately or it will be suspended. Click here: http://paypa1-security.com/verify',
            'sender': 'security@paypa1-security.com',
            'subject': 'URGENT: Account Verification Required',
            'expected_type': 'PHISHING'
        },
        {
            'name': 'Legitimate - Business Meeting',
            'text': 'Team meeting scheduled for tomorrow at 2 PM in conference room B. Please confirm your attendance.',
            'sender': 'hr@company.com',
            'subject': 'Team Meeting Tomorrow',
            'expected_type': 'LEGITIMATE'
        },
        {
            'name': 'Spam - Lottery Scam',
            'text': 'Congratulations! You have won $1,000,000 in our lottery. Click here to claim your prize now!',
            'sender': 'lottery@winner.com',
            'subject': 'You Won!!!',
            'expected_type': 'SPAM'
        },
        {
            'name': 'Phishing - Microsoft Security',
            'text': 'Your Microsoft account has been compromised. Click here to reset your password immediately: http://microsoft-security-update.com/reset',
            'sender': 'security@microsoft-security-update.com',
            'subject': 'Security Alert: Account Compromised',
            'expected_type': 'PHISHING'
        },
        {
            'name': 'Legitimate - Newsletter',
            'text': 'This week in tech: Latest updates from our team. Read our blog for the newest developments.',
            'sender': 'newsletter@techcompany.com',
            'subject': 'Weekly Tech Newsletter',
            'expected_type': 'LEGITIMATE'
        }
    ]
    
    print("\n" + "="*80)
    print("PHISHING DETECTION SYSTEM TESTS")
    print("="*80)
    
    passed = 0
    total = len(test_cases)
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"\nTest {i}/{total}: {test_case['name']}")
        print("-" * 50)
        
        result = pipeline.process_single_email(
            test_case['text'],
            test_case['sender'],
            test_case['subject']
        )
        
        detected_type = result['email_type']
        expected_type = test_case['expected_type']
        
        print(f"Expected: {expected_type}")
        print(f"Detected: {detected_type}")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Risk Score: {result['final_risk_score']:.2f}")
        print(f"ML Confidence: {result['ml_prediction']['confidence']:.2f}")
        
        if detected_type == expected_type:
            print("✅ PASSED")
            passed += 1
        else:
            print("❌ FAILED")
        
        # Show top risk factors
        if result['risk_analysis']['risk_factors']:
            print("Top Risk Factors:")
            for factor in result['risk_analysis']['risk_factors'][:3]:
                print(f"  - {factor}")
    
    print("\n" + "="*80)
    print(f"TEST RESULTS: {passed}/{total} tests passed")
    print(f"Accuracy: {(passed/total)*100:.1f}%")
    print("="*80)
    
    if passed == total:
        logger.info("All tests passed successfully!")
    else:
        logger.warning(f"{total - passed} tests failed")

if __name__ == "__main__":
    main()
