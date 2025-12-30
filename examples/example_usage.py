#!/usr/bin/env python3
"""
Example usage of the GPU-accelerated password cracker
"""

import hashlib
import time
from main import PasswordCracker
from hash_algorithms import PasswordGenerator, RainbowTable


def example_basic_cracking():
    """Example 1: Basic password cracking"""
    print("Example 1: Basic Password Cracking")
    print("-" * 40)
    
    # Create a test hash
    test_password = "test123"
    target_hash = hashlib.md5(test_password.encode()).hexdigest()
    
    print(f"Target hash: {target_hash}")
    print(f"Target password: {test_password}")
    print()
    
    # Initialize cracker
    cracker = PasswordCracker('md5', use_gpu=False)  # Use CPU for this example
    
    # Crack with brute force
    print("Starting brute force attack...")
    start_time = time.time()
    
    result = cracker.crack_brute_force(
        target_hash,
        charset="abcdefghijklmnopqrstuvwxyz0123456789",
        min_length=1,
        max_length=7
    )
    
    end_time = time.time()
    
    print(f"Password found: {result}")
    print(f"Time taken: {end_time - start_time:.2f} seconds")
    print()


def example_dictionary_attack():
    """Example 2: Dictionary attack"""
    print("Example 2: Dictionary Attack")
    print("-" * 40)
    
    # Create a temporary wordlist
    wordlist_content = """
    admin
    password
    123456
    qwerty
    letmein
    test123
    guest
    user
    login
    welcome
    """.strip()
    
    with open("example_wordlist.txt", "w") as f:
        f.write(wordlist_content)
    
    # Test with a password from the wordlist
    test_password = "test123"
    target_hash = hashlib.md5(test_password.encode()).hexdigest()
    
    print(f"Target hash: {target_hash}")
    print(f"Target password: {test_password}")
    print()
    
    cracker = PasswordCracker('md5', use_gpu=False)
    
    print("Starting dictionary attack...")
    start_time = time.time()
    
    result = cracker.crack_dictionary(target_hash, "example_wordlist.txt")
    
    end_time = time.time()
    
    print(f"Password found: {result}")
    print(f"Time taken: {end_time - start_time:.2f} seconds")
    
    # Clean up
    import os
    os.remove("example_wordlist.txt")
    print()


def example_multiple_algorithms():
    """Example 3: Multiple hash algorithms"""
    print("Example 3: Multiple Hash Algorithms")
    print("-" * 40)
    
    test_password = "example"
    
    algorithms = {
        'md5': hashlib.md5,
        'sha1': hashlib.sha1,
        'sha256': hashlib.sha256
    }
    
    for algorithm_name, hash_func in algorithms.items():
        target_hash = hash_func(test_password.encode()).hexdigest()
        
        print(f"Algorithm: {algorithm_name.upper()}")
        print(f"Target hash: {target_hash}")
        
        cracker = PasswordCracker(algorithm_name, use_gpu=False)
        
        start_time = time.time()
        result = cracker.crack_brute_force(
            target_hash,
            charset="example",
            min_length=len(test_password),
            max_length=len(test_password)
        )
        end_time = time.time()
        
        print(f"Password found: {result}")
        print(f"Time taken: {end_time - start_time:.2f} seconds")
        print()


def example_mask_attack():
    """Example 4: Mask-based attack"""
    print("Example 4: Mask-Based Attack")
    print("-" * 40)
    
    # Generate passwords using mask
    generator = PasswordGenerator()
    
    # Example: 8 lowercase letters
    mask = "?l?l?l?l?l?l?l?l"
    print(f"Generating passwords for mask: {mask}")
    
    passwords = list(generator.mask_attack(mask))
    print(f"Generated {len(passwords)} passwords")
    print(f"First 5: {passwords[:5]}")
    print(f"Last 5: {passwords[-5:]}")
    
    # Test with one of the generated passwords
    test_password = passwords[0]  # 'aaaaaaaa'
    target_hash = hashlib.md5(test_password.encode()).hexdigest()
    
    print(f"\\nTesting with password: {test_password}")
    print(f"Target hash: {target_hash}")
    
    cracker = PasswordCracker('md5', use_gpu=False)
    
    start_time = time.time()
    result = cracker.crack_brute_force(
        target_hash,
        charset="abcdefghijklmnopqrstuvwxyz",
        min_length=8,
        max_length=8
    )
    end_time = time.time()
    
    print(f"Password found: {result}")
    print(f"Time taken: {end_time - start_time:.2f} seconds")
    print()


def example_rainbow_table():
    """Example 5: Rainbow table"""
    print("Example 5: Rainbow Table")
    print("-" * 40)
    
    rainbow = RainbowTable('md5')
    
    # Generate a rainbow chain
    start_password = "test"
    chain = rainbow.generate_chain(start_password, chain_length=10)
    
    print(f"Rainbow chain for '{start_password}':")
    for i, password in enumerate(chain[:5]):  # Show first 5
        print(f"  Step {i}: {password}")
    print("  ...")
    print(f"  Step {len(chain)-1}: {chain[-1]}")
    
    # Add to table
    end_hash = hashlib.md5(chain[-1].encode()).hexdigest()
    rainbow.add_to_table(start_password, end_hash)
    
    # Lookup
    result = rainbow.lookup(end_hash)
    print(f"\\nLookup result: {result}")
    print()


def example_performance_comparison():
    """Example 6: Performance comparison"""
    print("Example 6: Performance Comparison")
    print("-" * 40)
    
    test_password = "perf123"
    target_hash = hashlib.md5(test_password.encode()).hexdigest()
    
    charset = "abcdefghijklmnopqrstuvwxyz0123456789"
    
    # CPU performance
    print("CPU Performance:")
    cracker_cpu = PasswordCracker('md5', use_gpu=False)
    
    start_time = time.time()
    result = cracker_cpu.crack_brute_force(
        target_hash,
        charset=charset,
        min_length=1,
        max_length=7
    )
    cpu_time = time.time() - start_time
    
    print(f"  Password found: {result}")
    print(f"  Time taken: {cpu_time:.2f} seconds")
    
    # GPU performance (if available)
    try:
        import pycuda.autoinit
        print("\\nGPU Performance:")
        
        cracker_gpu = PasswordCracker('md5', use_gpu=True)
        
        start_time = time.time()
        result = cracker_gpu.crack_brute_force(
            target_hash,
            charset=charset,
            min_length=1,
            max_length=7
        )
        gpu_time = time.time() - start_time
        
        print(f"  Password found: {result}")
        print(f"  Time taken: {gpu_time:.2f} seconds")
        print(f"  Speedup: {cpu_time/gpu_time:.2f}x")
        
    except ImportError:
        print("\\nGPU not available - PyCUDA not installed")


def main():
    """Run all examples"""
    print("GPU-Accelerated Password Cracker Examples")
    print("=" * 50)
    print()
    
    examples = [
        example_basic_cracking,
        example_dictionary_attack,
        example_multiple_algorithms,
        example_mask_attack,
        example_rainbow_table,
        example_performance_comparison
    ]
    
    for example in examples:
        try:
            example()
        except Exception as e:
            print(f"Error in {example.__name__}: {e}")
            print()
    
    print("All examples completed!")


if __name__ == "__main__":
    main()
