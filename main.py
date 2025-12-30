#!/usr/bin/env python3
"""
GPU-Accelerated Password Cracker
Optimized password cracking tool with CUDA support for high-performance parallel processing
"""

import argparse
import hashlib
import string
import time
from itertools import product
from tqdm import tqdm
import numpy as np
try:
    import pycuda.autoinit
    import pycuda.driver as cuda
    from pycuda.compiler import SourceModule
    CUDA_AVAILABLE = True
except ImportError:
    CUDA_AVAILABLE = False
    print("Warning: PyCUDA not available. Falling back to CPU-only mode.")


class PasswordCracker:
    def __init__(self, hash_algorithm='md5', use_gpu=True):
        self.hash_algorithm = hash_algorithm.lower()
        self.use_gpu = use_gpu and CUDA_AVAILABLE
        self.target_hash = None
        self.found_password = None
        
        if self.use_gpu:
            self._init_cuda()
    
    def _init_cuda(self):
        """Initialize CUDA context and compile kernels"""
        if not CUDA_AVAILABLE:
            raise RuntimeError("CUDA not available")
        
        # CUDA kernel for parallel hashing
        cuda_kernel = """
        #include <stdio.h>
        #include <stdint.h>
        
        __device__ uint32_t rotate_left(uint32_t x, uint32_t n) {
            return (x << n) | (x >> (32 - n));
        }
        
        __device__ uint32_t f(uint32_t b, uint32_t c, uint32_t d) {
            return (b & c) | (~b & d);
        }
        
        __device__ uint32_t g(uint32_t b, uint32_t c, uint32_t d) {
            return (b & d) | (c & ~d);
        }
        
        __device__ uint32_t h(uint32_t b, uint32_t c, uint32_t d) {
            return b ^ c ^ d;
        }
        
        __device__ void md5_hash(const char* password, uint8_t* output) {
            uint32_t h0 = 0x67452301;
            uint32_t h1 = 0xEFCDAB89;
            uint32_t h2 = 0x98BADCFE;
            uint32_t h3 = 0x10325476;
            
            uint32_t w[16];
            uint32_t a, b, c, d;
            
            // Initialize message schedule
            for (int i = 0; i < 16; i++) {
                w[i] = 0;
            }
            
            // Copy password to message schedule
            int len = 0;
            while (password[len] != '\\0' && len < 64) {
                w[len/4] |= ((uint32_t)password[len]) << (8 * (len % 4));
                len++;
            }
            
            // Append length and padding
            w[len/4] |= ((uint32_t)0x80) << (8 * (len % 4));
            w[14] = len * 8;
            
            // Main MD5 rounds
            for (int i = 0; i < 64; i++) {
                uint32_t f_val, g_val;
                
                if (i < 16) {
                    f_val = f(b, c, d);
                    g_val = i;
                } else if (i < 32) {
                    f_val = g(b, c, d);
                    g_val = (5 * i + 1) % 16;
                } else if (i < 48) {
                    f_val = h(b, c, d);
                    g_val = (3 * i + 5) % 16;
                } else {
                    f_val = h(b, c, d);
                    g_val = (7 * i) % 16;
                }
                
                uint32_t temp = d;
                d = c;
                c = b;
                b = b + rotate_left(a + f_val + 0x5A827999 + w[g_val], 5);
                a = temp;
            }
            
            // Add to hash values
            h0 += a;
            h1 += b;
            h2 += c;
            h3 += d;
            
            // Output hash
            for (int i = 0; i < 4; i++) {
                output[i] = (h0 >> (8 * i)) & 0xFF;
                output[i + 4] = (h1 >> (8 * i)) & 0xFF;
                output[i + 8] = (h2 >> (8 * i)) & 0xFF;
                output[i + 12] = (h3 >> (8 * i)) & 0xFF;
            }
        }
        
        __global__ void crack_password_kernel(const char* passwords, uint8_t* target_hash, 
                                            uint8_t* results, int* found_flag, int num_passwords) {
            int idx = blockIdx.x * blockDim.x + threadIdx.x;
            
            if (idx >= num_passwords || *found_flag) {
                return;
            }
            
            uint8_t computed_hash[16];
            md5_hash(&passwords[idx * 64], computed_hash);
            
            // Compare with target hash
            bool match = true;
            for (int i = 0; i < 16; i++) {
                if (computed_hash[i] != target_hash[i]) {
                    match = false;
                    break;
                }
            }
            
            if (match) {
                *found_flag = 1;
                // Copy the found password to results
                for (int i = 0; i < 64; i++) {
                    results[i] = passwords[idx * 64 + i];
                }
            }
        }
        """
        
        self.cuda_module = SourceModule(cuda_kernel)
        self.crack_kernel = self.cuda_module.get_function("crack_password_kernel")
    
    def _cpu_hash(self, password):
        """CPU-based hash function"""
        if self.hash_algorithm == 'md5':
            return hashlib.md5(password.encode()).hexdigest()
        elif self.hash_algorithm == 'sha1':
            return hashlib.sha1(password.encode()).hexdigest()
        elif self.hash_algorithm == 'sha256':
            return hashlib.sha256(password.encode()).hexdigest()
        else:
            raise ValueError(f"Unsupported hash algorithm: {self.hash_algorithm}")
    
    def generate_passwords(self, charset, min_length, max_length):
        """Generate password candidates"""
        for length in range(min_length, max_length + 1):
            for combo in product(charset, repeat=length):
                yield ''.join(combo)
    
    def crack_brute_force(self, target_hash, charset=string.ascii_lowercase + string.digits, 
                         min_length=1, max_length=8):
        """Brute force password cracking"""
        self.target_hash = target_hash.lower()
        
        if self.use_gpu:
            return self._gpu_brute_force(charset, min_length, max_length)
        else:
            return self._cpu_brute_force(charset, min_length, max_length)
    
    def _cpu_brute_force(self, charset, min_length, max_length):
        """CPU-based brute force cracking"""
        total_combinations = sum(len(charset) ** length for length in range(min_length, max_length + 1))
        
        with tqdm(total=total_combinations, desc="Cracking (CPU)", unit="hashes") as pbar:
            for password in self.generate_passwords(charset, min_length, max_length):
                if self._cpu_hash(password) == self.target_hash:
                    self.found_password = password
                    pbar.update()
                    return password
                pbar.update(1)
        
        return None
    
    def _gpu_brute_force(self, charset, min_length, max_length):
        """GPU-accelerated brute force cracking"""
        # Convert target hash to bytes
        target_bytes = bytes.fromhex(self.target_hash)
        target_gpu = cuda.to_device(target_bytes)
        
        # GPU memory allocation
        batch_size = 1000000  # Process 1M passwords at a time
        passwords_gpu = cuda.to_device(np.zeros(batch_size * 64, dtype=np.uint8))
        results_gpu = cuda.to_device(np.zeros(64, dtype=np.uint8))
        found_flag_gpu = cuda.to_device(np.array([0], dtype=np.int32))
        
        total_combinations = sum(len(charset) ** length for length in range(min_length, max_length + 1))
        processed = 0
        
        with tqdm(total=total_combinations, desc="Cracking (GPU)", unit="hashes") as pbar:
            password_generator = self.generate_passwords(charset, min_length, max_length)
            
            while processed < total_combinations:
                # Prepare batch
                batch_passwords = []
                for _ in range(batch_size):
                    try:
                        password = next(password_generator)
                        # Pad to 64 bytes
                        padded_password = password.ljust(64, '\\0')
                        batch_passwords.extend([ord(c) for c in padded_password])
                    except StopIteration:
                        break
                
                if not batch_passwords:
                    break
                
                # Copy passwords to GPU
                passwords_gpu = cuda.to_device(np.array(batch_passwords, dtype=np.uint8))
                
                # Reset found flag
                found_flag_gpu = cuda.to_device(np.array([0], dtype=np.int32))
                
                # Launch kernel
                block_size = 256
                grid_size = (len(batch_passwords) // 64 + block_size - 1) // block_size
                
                self.crack_kernel(
                    passwords_gpu, target_gpu, results_gpu, found_flag_gpu,
                    np.int32(len(batch_passwords) // 64),
                    block=(block_size, 1, 1),
                    grid=(grid_size, 1, 1)
                )
                
                # Check if password found
                found_flag = cuda.from_device(found_flag_gpu, (1,), np.int32)[0]
                if found_flag:
                    result = cuda.from_device(results_gpu, (64,), np.uint8)
                    password_bytes = bytes(result).rstrip(b'\\0')
                    self.found_password = password_bytes.decode('utf-8')
                    pbar.update(len(batch_passwords) // 64)
                    return self.found_password
                
                processed += len(batch_passwords) // 64
                pbar.update(len(batch_passwords) // 64)
        
        return None
    
    def crack_dictionary(self, target_hash, wordlist_path):
        """Dictionary attack"""
        self.target_hash = target_hash.lower()
        
        try:
            with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                total_lines = sum(1 for _ in f)
                f.seek(0)
                
                with tqdm(total=total_lines, desc="Dictionary attack", unit="words") as pbar:
                    for line in f:
                        password = line.strip()
                        if self._cpu_hash(password) == self.target_hash:
                            self.found_password = password
                            pbar.update()
                            return password
                        pbar.update(1)
        except FileNotFoundError:
            print(f"Wordlist file not found: {wordlist_path}")
            return None
        
        return None


def main():
    parser = argparse.ArgumentParser(description="GPU-Accelerated Password Cracker")
    parser.add_argument("hash", help="Target hash to crack")
    parser.add_argument("-a", "--algorithm", choices=['md5', 'sha1', 'sha256'], 
                       default='md5', help="Hash algorithm")
    parser.add_argument("-c", "--charset", 
                       default=string.ascii_lowercase + string.digits,
                       help="Character set for brute force")
    parser.add_argument("-m", "--min-length", type=int, default=1, 
                       help="Minimum password length")
    parser.add_argument("-M", "--max-length", type=int, default=8, 
                       help="Maximum password length")
    parser.add_argument("-w", "--wordlist", help="Wordlist file for dictionary attack")
    parser.add_argument("--cpu-only", action="store_true", 
                       help="Force CPU-only mode")
    parser.add_argument("--benchmark", action="store_true",
                       help="Run performance benchmark")
    
    args = parser.parse_args()
    
    if args.benchmark:
        run_benchmark()
        return
    
    cracker = PasswordCracker(args.algorithm, use_gpu=not args.cpu_only)
    
    print(f"Target hash: {args.hash}")
    print(f"Algorithm: {args.algorithm}")
    print(f"GPU acceleration: {'Enabled' if cracker.use_gpu else 'Disabled'}")
    print()
    
    start_time = time.time()
    
    if args.wordlist:
        print("Starting dictionary attack...")
        result = cracker.crack_dictionary(args.hash, args.wordlist)
    else:
        print("Starting brute force attack...")
        result = cracker.crack_brute_force(args.hash, args.charset, 
                                          args.min_length, args.max_length)
    
    end_time = time.time()
    
    print()
    if result:
        print(f"Password found: {result}")
        print(f"Time taken: {end_time - start_time:.2f} seconds")
    else:
        print("Password not found")
        print(f"Time taken: {end_time - start_time:.2f} seconds")


def run_benchmark():
    """Run performance benchmark"""
    print("Running performance benchmark...")
    
    # Test hash
    test_hash = hashlib.md5(b"test123").hexdigest()
    
    # CPU benchmark
    print("\\nCPU Benchmark:")
    start = time.time()
    cracker_cpu = PasswordCracker('md5', use_gpu=False)
    result = cracker_cpu.crack_brute_force(test_hash, string.ascii_lowercase, 4, 7)
    cpu_time = time.time() - start
    print(f"CPU time: {cpu_time:.2f} seconds")
    
    if CUDA_AVAILABLE:
        # GPU benchmark
        print("\\nGPU Benchmark:")
        start = time.time()
        cracker_gpu = PasswordCracker('md5', use_gpu=True)
        result = cracker_gpu.crack_brute_force(test_hash, string.ascii_lowercase, 4, 7)
        gpu_time = time.time() - start
        print(f"GPU time: {gpu_time:.2f} seconds")
        print(f"Speedup: {cpu_time/gpu_time:.2f}x")


if __name__ == "__main__":
    main()
