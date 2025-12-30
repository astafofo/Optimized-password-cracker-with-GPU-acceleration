#!/usr/bin/env python3
"""
Test suite for the GPU-accelerated password cracker
"""

import unittest
import hashlib
import tempfile
import os
from main import PasswordCracker
from hash_algorithms import HashAlgorithms, PasswordGenerator, RainbowTable


class TestPasswordCracker(unittest.TestCase):
    """Test cases for PasswordCracker class"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.cracker = PasswordCracker('md5', use_gpu=False)
        self.test_passwords = {
            'test': '098f6bcd4621d373cade4e832627b4f6',
            'password': '5f4dcc3b5aa765d61d8327deb882cf99',
            '123456': 'e10adc3949ba59abbe56e057f20f883e',
            'admin': '21232f297a57a5a743894a0e4a801fc3'
        }
    
    def test_cpu_hash_md5(self):
        """Test MD5 hashing on CPU"""
        for password, expected_hash in self.test_passwords.items():
            result = self.cracker._cpu_hash(password)
            self.assertEqual(result, expected_hash)
    
    def test_cpu_hash_sha1(self):
        """Test SHA-1 hashing on CPU"""
        cracker_sha1 = PasswordCracker('sha1', use_gpu=False)
        test_password = 'test'
        expected = hashlib.sha1(test_password.encode()).hexdigest()
        result = cracker_sha1._cpu_hash(test_password)
        self.assertEqual(result, expected)
    
    def test_cpu_hash_sha256(self):
        """Test SHA-256 hashing on CPU"""
        cracker_sha256 = PasswordCracker('sha256', use_gpu=False)
        test_password = 'test'
        expected = hashlib.sha256(test_password.encode()).hexdigest()
        result = cracker_sha256._cpu_hash(test_password)
        self.assertEqual(result, expected)
    
    def test_crack_simple_password(self):
        """Test cracking simple passwords"""
        # Test with very short password for quick testing
        test_hash = hashlib.md5(b'abc').hexdigest()
        result = self.cracker.crack_brute_force(
            test_hash, 
            charset='abc', 
            min_length=1, 
            max_length=3
        )
        self.assertEqual(result, 'abc')
    
    def test_dictionary_attack(self):
        """Test dictionary attack"""
        # Create temporary wordlist
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            f.write('wrong1\\nwrong2\\ntest\\nwrong3\\n')
            wordlist_path = f.name
        
        try:
            test_hash = hashlib.md5(b'test').hexdigest()
            result = self.cracker.crack_dictionary(test_hash, wordlist_path)
            self.assertEqual(result, 'test')
        finally:
            os.unlink(wordlist_path)
    
    def test_password_generation(self):
        """Test password generation"""
        passwords = list(self.cracker.generate_passwords('ab', 1, 2))
        expected = ['a', 'b', 'aa', 'ab', 'ba', 'bb']
        self.assertEqual(passwords, expected)


class TestHashAlgorithms(unittest.TestCase):
    """Test cases for extended hash algorithms"""
    
    def test_sha256_hash(self):
        """Test SHA-256 implementation"""
        test_password = 'test'
        expected = hashlib.sha256(test_password.encode()).hexdigest()
        result = HashAlgorithms.sha256_hash(test_password)
        self.assertEqual(result, expected)
    
    def test_bcrypt_hash(self):
        """Test bcrypt implementation"""
        test_password = 'test'
        hashed = HashAlgorithms.bcrypt_hash(test_password)
        self.assertTrue(HashAlgorithms.verify_bcrypt(test_password, hashed))
        self.assertFalse(HashAlgorithms.verify_bcrypt('wrong', hashed))
    
    def test_common_patterns(self):
        """Test common password patterns"""
        patterns = PasswordGenerator.common_patterns()
        self.assertIn('password', patterns)
        self.assertIn('123456', patterns)
        self.assertIn('qwerty', patterns)
    
    def test_mask_attack(self):
        """Test mask attack generation"""
        # Test simple mask
        generator = PasswordGenerator()
        passwords = list(generator.mask_attack('?l?l'))
        expected_count = 26 * 26  # 26 lowercase letters squared
        self.assertEqual(len(passwords), expected_count)
        self.assertIn('aa', passwords)
        self.assertIn('zz', passwords)


class TestRainbowTable(unittest.TestCase):
    """Test cases for rainbow table implementation"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.rainbow = RainbowTable('md5')
    
    def test_chain_generation(self):
        """Test rainbow chain generation"""
        chain = self.rainbow.generate_chain('test', chain_length=10)
        self.assertEqual(len(chain), 11)  # 10 steps + initial
        self.assertEqual(chain[0], 'test')
    
    def test_reduction_function(self):
        """Test reduction function"""
        hash_value = '098f6bcd4621d373cade4e832627b4f6'
        reduced = self.rainbow.reduction_function(hash_value, 0)
        self.assertIsInstance(reduced, str)
        self.assertEqual(len(reduced), 8)
    
    def test_table_operations(self):
        """Test rainbow table operations"""
        self.rainbow.add_to_table('start', 'end_hash')
        result = self.rainbow.lookup('end_hash')
        self.assertEqual(result, 'start')
        result = self.rainbow.lookup('nonexistent')
        self.assertIsNone(result)


class TestPerformance(unittest.TestCase):
    """Performance tests"""
    
    def test_hash_performance(self):
        """Test hash calculation performance"""
        import time
        
        cracker = PasswordCracker('md5', use_gpu=False)
        test_password = 'test12345'
        iterations = 10000
        
        start_time = time.time()
        for _ in range(iterations):
            cracker._cpu_hash(test_password)
        end_time = time.time()
        
        hashes_per_second = iterations / (end_time - start_time)
        self.assertGreater(hashes_per_second, 1000)  # Should be at least 1000 hashes/sec
    
    def test_password_generation_performance(self):
        """Test password generation performance"""
        import time
        
        cracker = PasswordCracker('md5', use_gpu=False)
        charset = 'abc'
        max_length = 4
        
        start_time = time.time()
        passwords = list(cracker.generate_passwords(charset, 1, max_length))
        end_time = time.time()
        
        expected_count = sum(len(charset) ** length for length in range(1, max_length + 1))
        self.assertEqual(len(passwords), expected_count)
        
        passwords_per_second = len(passwords) / (end_time - start_time)
        self.assertGreater(passwords_per_second, 1000)  # Should be at least 1000 passwords/sec


def run_integration_tests():
    """Run integration tests with real-world scenarios"""
    print("Running integration tests...")
    
    # Test 1: Crack known password
    print("\\nTest 1: Cracking known password")
    cracker = PasswordCracker('md5', use_gpu=False)
    target_hash = hashlib.md5(b'test').hexdigest()
    
    start_time = time.time()
    result = cracker.crack_brute_force(target_hash, charset='test', min_length=4, max_length=4)
    end_time = time.time()
    
    assert result == 'test', f"Expected 'test', got '{result}'"
    print(f"✓ Password cracked: '{result}' in {end_time - start_time:.2f} seconds")
    
    # Test 2: Dictionary attack
    print("\\nTest 2: Dictionary attack")
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
        f.write('admin\\nuser\\ntest\\npassword\\n')
        wordlist_path = f.name
    
    try:
        target_hash = hashlib.md5(b'password').hexdigest()
        start_time = time.time()
        result = cracker.crack_dictionary(target_hash, wordlist_path)
        end_time = time.time()
        
        assert result == 'password', f"Expected 'password', got '{result}'"
        print(f"✓ Dictionary attack successful: '{result}' in {end_time - start_time:.2f} seconds")
    finally:
        os.unlink(wordlist_path)
    
    # Test 3: Multiple algorithms
    print("\\nTest 3: Multiple hash algorithms")
    test_password = 'integration'
    
    algorithms = ['md5', 'sha1', 'sha256']
    for algorithm in algorithms:
        cracker = PasswordCracker(algorithm, use_gpu=False)
        if algorithm == 'md5':
            target_hash = hashlib.md5(test_password.encode()).hexdigest()
        elif algorithm == 'sha1':
            target_hash = hashlib.sha1(test_password.encode()).hexdigest()
        elif algorithm == 'sha256':
            target_hash = hashlib.sha256(test_password.encode()).hexdigest()
        
        result = cracker.crack_brute_force(
            target_hash, 
            charset='integration', 
            min_length=len(test_password), 
            max_length=len(test_password)
        )
        
        assert result == test_password, f"Expected '{test_password}', got '{result}' for {algorithm}"
        print(f"✓ {algorithm.upper()}: Successfully cracked '{result}'")
    
    print("\\n✓ All integration tests passed!")


if __name__ == '__main__':
    import time
    
    print("Password Cracker Test Suite")
    print("=" * 40)
    
    # Run unit tests
    print("\\nRunning unit tests...")
    unittest.main(argv=[''], exit=False, verbosity=2)
    
    # Run integration tests
    run_integration_tests()
    
    print("\\n" + "=" * 40)
    print("All tests completed!")
