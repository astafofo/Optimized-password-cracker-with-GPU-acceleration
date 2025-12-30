#!/usr/bin/env python3
"""
Setup script for the GPU-accelerated password cracker
"""

from setuptools import setup, find_packages
import os

# Read README file
def read_readme():
    with open("README.md", "r", encoding="utf-8") as fh:
        return fh.read()

# Read requirements
def read_requirements():
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="gpu-password-cracker",
    version="1.0.0",
    author="Password Security Research",
    author_email="research@example.com",
    description="High-performance GPU-accelerated password cracker",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/your-repo/password-cracker-gpu",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Security :: Cryptography",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.7",
    install_requires=read_requirements(),
    extras_require={
        "gpu": [
            "pycuda>=2022.1",
        ],
        "dev": [
            "pytest>=6.0",
            "pytest-cov>=2.0",
            "black>=21.0",
            "flake8>=3.8",
        ],
    },
    entry_points={
        "console_scripts": [
            "gpu-cracker=main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "": ["*.cu", "*.json", "*.md", "*.txt"],
    },
    zip_safe=False,
    keywords="password cracking gpu cuda security cryptography",
    project_urls={
        "Bug Reports": "https://github.com/your-repo/password-cracker-gpu/issues",
        "Source": "https://github.com/your-repo/password-cracker-gpu",
        "Documentation": "https://github.com/your-repo/password-cracker-gpu/blob/main/README.md",
    },
)
