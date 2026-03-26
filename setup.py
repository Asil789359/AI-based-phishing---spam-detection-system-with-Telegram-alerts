from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="phishing-spam-detector",
    version="1.0.0",
    author="Security Team",
    author_email="security@example.com",
    description="AI-based phishing and spam detection system with Telegram alerts",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/example/phishing-spam-detector",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: System Administrators",
        "Topic :: Security",
        "Topic :: Communications :: Email",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=6.0",
            "black>=21.0",
            "flake8>=3.8",
            "mypy>=0.800",
        ],
    },
    entry_points={
        "console_scripts": [
            "phishing-detector=main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "": ["*.md", "*.txt", "*.yml", "*.yaml"],
    },
    keywords="phishing spam detection email security machine learning telegram",
    project_urls={
        "Bug Reports": "https://github.com/example/phishing-spam-detector/issues",
        "Source": "https://github.com/example/phishing-spam-detector",
        "Documentation": "https://github.com/example/phishing-spam-detector/wiki",
    },
)
