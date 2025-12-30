# GPU-Accelerated Password Cracker

A high-performance password cracking tool optimized with CUDA GPU acceleration for parallel processing. Supports multiple hash algorithms and attack vectors.

## Features

- **GPU Acceleration**: CUDA-based parallel processing for massive speedup
- **Multiple Algorithms**: MD5, SHA-1, SHA-256, and bcrypt support
- **Attack Modes**: Brute force, dictionary, and mask attacks
- **Performance Optimized**: Batch processing and memory-efficient algorithms
- **Cross-Platform**: Works on Windows, Linux, and macOS (with CUDA)
- **Benchmarking**: Built-in performance comparison tools

## Requirements

### System Requirements
- NVIDIA GPU with CUDA support (for GPU acceleration)
- Python 3.7+
- CUDA Toolkit 11.0 or higher

### Python Dependencies
```bash
pip install -r requirements.txt
```

### Optional Dependencies
- PyCUDA for GPU acceleration
- pycryptodome for extended hash algorithms

## Installation

1. Clone the repository:
```bash
git clone https://github.com/your-repo/password-cracker-gpu
cd password-cracker-gpu
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Install CUDA Toolkit (if not already installed):
   - Download from [NVIDIA CUDA Toolkit](https://developer.nvidia.com/cuda-toolkit)
   - Follow installation instructions for your platform

## Usage

### Basic Usage

```bash
# Crack MD5 hash with brute force
python main.py 5f4dcc3b5aa765d61d8327deb882cf99

# Crack with specific algorithm
python main.py -a sha256 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8

# Use dictionary attack
python main.py -w wordlist.txt 5f4dcc3b5aa765d61d8327deb882cf99

# Specify character set and length range
python main.py -c "abcdefghijklmnopqrstuvwxyz0123456789" -m 4 -M 8 5f4dcc3b5aa765d61d8327deb882cf99
```

### Advanced Options

```bash
# Force CPU-only mode
python main.py --cpu-only 5f4dcc3b5aa765d61d8327deb882cf99

# Run performance benchmark
python main.py --benchmark

# Use custom character set
python main.py -c "abc123!@#" 5f4dcc3b5aa765d61d8327deb882cf99

# Custom attack parameters
python main.py -m 6 -M 10 -c "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" 5f4dcc3b5aa765d61d8327deb882cf99
```

### Configuration

The tool uses a `config.json` file for advanced configuration:

```json
{
    "gpu": {
        "enabled": true,
        "batch_size": 1000000,
        "block_size": 256,
        "grid_size": 1000,
        "memory_limit_mb": 4096
    },
    "algorithms": {
        "md5": {"enabled": true, "gpu_accelerated": true},
        "sha1": {"enabled": true, "gpu_accelerated": true},
        "sha256": {"enabled": true, "gpu_accelerated": true},
        "bcrypt": {"enabled": true, "gpu_accelerated": false}
    },
    "attack": {
        "default_charset": "abcdefghijklmnopqrstuvwxyz0123456789",
        "min_length": 1,
        "max_length": 8,
        "max_attempts": 1000000000,
        "timeout_seconds": 3600
    }
}
```

## Performance

### Benchmarks

Typical performance improvements with GPU acceleration:

| Algorithm | CPU (hashes/sec) | GPU (hashes/sec) | Speedup |
|-----------|------------------|------------------|---------|
| MD5       | 2,000,000        | 200,000,000      | 100x    |
| SHA-1     | 1,500,000        | 150,000,000      | 100x    |
| SHA-256   | 800,000          | 80,000,000       | 100x    |

*Results may vary based on GPU model and configuration*

### Optimization Tips

1. **GPU Selection**: Use the most powerful GPU available
2. **Batch Size**: Adjust batch size based on GPU memory
3. **Character Sets**: Use smaller character sets when possible
4. **Length Limits**: Set realistic maximum password lengths

## Attack Modes

### Brute Force Attack
Generates all possible combinations within specified parameters.

```bash
python main.py -c "0123456789" -m 4 -M 4 <hash>
```

### Dictionary Attack
Uses a wordlist of common passwords.

```bash
python main.py -w rockyou.txt <hash>
```

### Mask Attack
Uses pattern-based password generation.

```python
from hash_algorithms import PasswordGenerator

# Example: 8 lowercase letters
generator = PasswordGenerator()
passwords = generator.mask_attack("?l?l?l?l?l?l?l?l")
```

## Supported Hash Algorithms

- **MD5**: Fast, widely used, cryptographically broken
- **SHA-1**: Faster than SHA-256, also broken
- **SHA-256**: Secure, widely used
- **bcrypt**: Slow, designed for passwords

## Character Sets

Predefined character sets are available:

- `lowercase`: abcdefghijklmnopqrstuvwxyz
- `uppercase`: ABCDEFGHIJKLMNOPQRSTUVWXYZ
- `digits`: 0123456789
- `alphanumeric`: All letters and digits
- `common`: Letters, digits, and common symbols
- `full`: All printable ASCII characters

## Examples

### Example 1: Simple MD5 Crack
```bash
# Target: password -> 5f4dcc3b5aa765d61d8327deb882cf99
python main.py 5f4dcc3b5aa765d61d8327deb882cf99
```

### Example 2: Complex Password with Custom Charset
```bash
# Target: P@ssw0rd123 -> 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
python main.py -a sha256 -c "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*" -m 8 -M 12 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

### Example 3: Dictionary Attack
```bash
# Create a wordlist
echo -e "admin\\npassword\\n123456\\nqwerty\\nletmein" > wordlist.txt

# Attack
python main.py -w wordlist.txt 5f4dcc3b5aa765d61d8327deb882cf99
```

## Troubleshooting

### CUDA Issues
```bash
# Check CUDA installation
nvidia-smi

# Check PyCUDA installation
python -c "import pycuda.autoinit; print('CUDA available')"
```

### Memory Issues
Reduce batch size in configuration:
```json
{
    "gpu": {
        "batch_size": 100000
    }
}
```

### Performance Issues
1. Ensure GPU is not being used by other processes
2. Check GPU temperature and throttling
3. Update GPU drivers
4. Optimize batch size for your GPU

## Security Considerations

⚠️ **Legal and Ethical Use Only**

This tool is designed for:
- Security testing and penetration testing
- Password strength analysis
- Educational purposes
- Recovering forgotten passwords

**Do not use for:**
- Unauthorized access to systems
- Malicious activities
- Violating privacy or laws

Always obtain proper authorization before testing any system.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Credits

- CUDA implementation based on NVIDIA CUDA samples
- Hash algorithms from various cryptographic libraries
- Performance optimization techniques from GPU computing research

## Support

For issues and questions:
- Create an issue on GitHub
- Check the troubleshooting section
- Review the configuration options

---

**Disclaimer**: This tool is for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with applicable laws and regulations.
