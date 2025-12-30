"""
Configuration file for the GPU password cracker
"""

import os
import json

class Config:
    """Configuration management for password cracker"""
    
    DEFAULT_CONFIG = {
        "gpu": {
            "enabled": True,
            "batch_size": 1000000,
            "block_size": 256,
            "grid_size": 1000,
            "memory_limit_mb": 4096
        },
        "algorithms": {
            "md5": {"enabled": True, "gpu_accelerated": True},
            "sha1": {"enabled": True, "gpu_accelerated": True},
            "sha256": {"enabled": True, "gpu_accelerated": True},
            "bcrypt": {"enabled": True, "gpu_accelerated": False}
        },
        "attack": {
            "default_charset": "abcdefghijklmnopqrstuvwxyz0123456789",
            "min_length": 1,
            "max_length": 8,
            "max_attempts": 1000000000,
            "timeout_seconds": 3600
        },
        "performance": {
            "progress_update_interval": 1000,
            "benchmark_iterations": 10,
            "enable_profiling": False
        },
        "output": {
            "verbose": False,
            "log_file": "password_cracker.log",
            "save_results": True,
            "results_file": "cracked_passwords.txt"
        }
    }
    
    def __init__(self, config_file="config.json"):
        self.config_file = config_file
        self.config = self.load_config()
    
    def load_config(self):
        """Load configuration from file or create default"""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    user_config = json.load(f)
                # Merge with default config
                config = self.DEFAULT_CONFIG.copy()
                self._deep_update(config, user_config)
                return config
            except Exception as e:
                print(f"Error loading config file: {e}")
                print("Using default configuration")
        
        # Create default config file
        self.save_config(self.DEFAULT_CONFIG)
        return self.DEFAULT_CONFIG.copy()
    
    def save_config(self, config=None):
        """Save configuration to file"""
        if config is None:
            config = self.config
        
        try:
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=4)
        except Exception as e:
            print(f"Error saving config file: {e}")
    
    def _deep_update(self, base_dict, update_dict):
        """Deep update dictionary"""
        for key, value in update_dict.items():
            if key in base_dict and isinstance(base_dict[key], dict) and isinstance(value, dict):
                self._deep_update(base_dict[key], value)
            else:
                base_dict[key] = value
    
    def get(self, key_path, default=None):
        """Get configuration value using dot notation"""
        keys = key_path.split('.')
        value = self.config
        
        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default
    
    def set(self, key_path, value):
        """Set configuration value using dot notation"""
        keys = key_path.split('.')
        config = self.config
        
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        
        config[keys[-1]] = value
    
    def get_gpu_config(self):
        """Get GPU configuration"""
        return self.config.get('gpu', {})
    
    def get_algorithm_config(self, algorithm):
        """Get algorithm-specific configuration"""
        return self.config.get('algorithms', {}).get(algorithm, {})
    
    def get_attack_config(self):
        """Get attack configuration"""
        return self.config.get('attack', {})
    
    def get_performance_config(self):
        """Get performance configuration"""
        return self.config.get('performance', {})
    
    def get_output_config(self):
        """Get output configuration"""
        return self.config.get('output', {})


# Predefined character sets
CHARSET_PRESETS = {
    "lowercase": "abcdefghijklmnopqrstuvwxyz",
    "uppercase": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 
    "digits": "0123456789",
    "alphanumeric": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "common": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*",
    "full": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?",
    "keyboard": "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890"
}

# Common password masks
COMMON_MASKS = [
    "?l?l?l?l?l?l?l?l",  # 8 lowercase
    "?u?l?l?l?l?l?l?l",  # 1 uppercase + 7 lowercase
    "?l?l?l?l?l?l?d?d",  # 6 lowercase + 2 digits
    "?l?l?l?l?d?d?d?d",  # 4 lowercase + 4 digits
    "?d?d?d?d?d?d?d?d",  # 8 digits
    "?l?d?l?d?l?d?l?d",  # alternating
    "?l?l?l?l?l?l?l?l?l?l",  # 10 lowercase
    "?u?l?l?l?l?l?l?l?l",  # 1 uppercase + 8 lowercase
    "?l?l?l?l?l?l?l?l?d?d",  # 8 lowercase + 2 digits
]

# Performance tuning parameters
PERFORMANCE_TUNING = {
    "low_end_gpu": {
        "batch_size": 100000,
        "block_size": 128,
        "grid_size": 500
    },
    "mid_range_gpu": {
        "batch_size": 500000,
        "block_size": 256,
        "grid_size": 1000
    },
    "high_end_gpu": {
        "batch_size": 2000000,
        "block_size": 512,
        "grid_size": 2000
    }
}
