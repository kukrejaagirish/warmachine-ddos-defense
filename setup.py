from setuptools import setup, find_packages

setup(
    name="warmachine-ddos-defense",
    version="1.0.0",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    description="Enterprise Autonomous L7 DDoS Mitigation, eBPF Threat Blocker & Adaptive Rate Limiting Engine",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "warmachine=warmachine.cli:main",
        ],
    },
)
