"""
Extended hash algorithm implementations for the password cracker
Including SHA-256 and bcrypt support
"""

import hashlib
import base64
import struct
import string
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import bcrypt


class HashAlgorithms:
    """Extended hash algorithm implementations"""
    
    @staticmethod
    def sha256_hash(password):
        """SHA-256 hash implementation"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    @staticmethod
    def bcrypt_hash(password, salt=None):
        """bcrypt hash implementation"""
        if salt is None:
            # Generate a random salt
            import os
            salt = bcrypt.gensalt()
        
        # Hash the password
        hashed = bcrypt.hash(password.encode(), salt)
        return hashed.decode('utf-8')
    
    @staticmethod
    def verify_bcrypt(password, hashed):
        """Verify bcrypt hash"""
        try:
            return bcrypt.check(password.encode(), hashed.encode())
        except:
            return False
    
    @staticmethod
    def sha256_cuda_kernel():
        """CUDA kernel for SHA-256"""
        kernel_code = """
        #include <stdio.h>
        #include <stdint.h>
        
        __device__ uint32_t rotate_right(uint32_t x, uint32_t n) {
            return (x >> n) | (x << (32 - n));
        }
        
        __device__ uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
            return (x & y) ^ (~x & z);
        }
        
        __device__ uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
            return (x & y) ^ (x & z) ^ (y & z);
        }
        
        __device__ uint32_t sigma0(uint32_t x) {
            return rotate_right(x, 2) ^ rotate_right(x, 13) ^ rotate_right(x, 22);
        }
        
        __device__ uint32_t sigma1(uint32_t x) {
            return rotate_right(x, 6) ^ rotate_right(x, 11) ^ rotate_right(x, 25);
        }
        
        __device__ uint32_t gamma0(uint32_t x) {
            return rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3);
        }
        
        __device__ uint32_t gamma1(uint32_t x) {
            return rotate_right(x, 17) ^ rotate_right(x, 19) ^ (x >> 10);
        }
        
        __device__ void sha256_transform(uint32_t *state, const uint8_t *block) {
            uint32_t w[64];
            uint32_t a, b, c, d, e, f, g, h;
            uint32_t t1, t2;
            
            // Initial hash values
            a = state[0]; b = state[1]; c = state[2]; d = state[3];
            e = state[4]; f = state[5]; g = state[6]; h = state[7];
            
            // Copy block to message schedule
            for (int i = 0; i < 16; i++) {
                w[i] = ((uint32_t)block[i*4] << 24) |
                       ((uint32_t)block[i*4+1] << 16) |
                       ((uint32_t)block[i*4+2] << 8) |
                       ((uint32_t)block[i*4+3]);
            }
            
            // Extend message schedule
            for (int i = 16; i < 64; i++) {
                w[i] = gamma1(w[i-2]) + w[i-7] + gamma0(w[i-15]) + w[i-16];
            }
            
            // SHA-256 round constants
            const uint32_t k[64] = {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
                0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
                0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
                0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
                0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
                0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
                0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
                0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
                0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
            };
            
            // Main compression loop
            for (int i = 0; i < 64; i++) {
                t1 = h + sigma1(e) + ch(e, f, g) + k[i] + w[i];
                t2 = sigma0(a) + maj(a, b, c);
                h = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }
            
            // Add to state
            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }
        
        __device__ void sha256_hash(const char* password, uint8_t* output) {
            uint32_t state[8] = {
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            };
            
            uint8_t block[64];
            int len = 0;
            
            // Copy password to block
            while (password[len] != '\\0' && len < 64) {
                block[len] = password[len];
                len++;
            }
            
            // Append bit and padding
            block[len] = 0x80;
            len++;
            
            // Pad with zeros
            while (len < 56) {
                block[len] = 0;
                len++;
            }
            
            // Append length (in bits)
            uint64_t bit_len = strlen(password) * 8;
            for (int i = 0; i < 8; i++) {
                block[56 + i] = (bit_len >> (8 * (7-i))) & 0xFF;
            }
            
            // Process block
            sha256_transform(state, block);
            
            // Output hash
            for (int i = 0; i < 8; i++) {
                for (int j = 0; j < 4; j++) {
                    output[i*4 + j] = (state[i] >> (8 * (3-j))) & 0xFF;
                }
            }
        }
        """
        return kernel_code


class PasswordGenerator:
    """Advanced password generation strategies"""
    
    @staticmethod
    def common_patterns():
        """Generate common password patterns"""
        patterns = []
        
        # Numeric patterns
        for year in range(1900, 2030):
            patterns.append(str(year))
        
        # Common keyboard patterns
        keyboard_patterns = [
            'qwerty', 'asdf', 'zxcv', 'qwertyuiop', 'asdfghjkl',
            'zxcvbnm', '123456', '123456789', 'password', 'admin'
        ]
        patterns.extend(keyboard_patterns)
        
        # Leet speak variations
        leet_dict = {'a': '@', 'e': '3', 'i': '1', 'o': '0', 's': '$', 't': '7'}
        
        return patterns
    
    @staticmethod
    def mask_attack(mask):
        """Generate passwords from mask patterns"""
        # Mask syntax:
        # ?l = lowercase letters
        # ?u = uppercase letters  
        # ?d = digits
        # ?s = special characters
        # ?a = all printable characters
        
        charsets = {
            '?l': string.ascii_lowercase,
            '?u': string.ascii_uppercase,
            '?d': string.digits,
            '?s': string.punctuation,
            '?a': string.printable
        }
        
        # Parse mask
        parsed = []
        i = 0
        while i < len(mask):
            if i + 1 < len(mask) and mask[i:i+2] in charsets:
                parsed.append(charsets[mask[i:i+2]])
                i += 2
            else:
                parsed.append(mask[i])
                i += 1
        
        # Generate combinations
        def generate_combinations(parsed_list, current=""):
            if not parsed_list:
                yield current
            else:
                char_set = parsed_list[0]
                if isinstance(char_set, str):
                    for char in char_set:
                        yield from generate_combinations(parsed_list[1:], current + char)
                else:
                    yield from generate_combinations(parsed_list[1:], current + char_set)
        
        return generate_combinations(parsed)


class RainbowTable:
    """Simple rainbow table implementation"""
    
    def __init__(self, hash_algorithm='md5'):
        self.hash_algorithm = hash_algorithm
        self.table = {}
    
    def generate_chain(self, password, chain_length=1000):
        """Generate a rainbow chain"""
        chain = [password]
        current = password
        
        for i in range(chain_length):
            if self.hash_algorithm == 'md5':
                current = hashlib.md5(current.encode()).hexdigest()
            elif self.hash_algorithm == 'sha1':
                current = hashlib.sha1(current.encode()).hexdigest()
            elif self.hash_algorithm == 'sha256':
                current = hashlib.sha256(current.encode()).hexdigest()
            
            # Reduction function
            current = self.reduction_function(current, i)
            chain.append(current)
        
        return chain
    
    def reduction_function(self, hash_value, position):
        """Simple reduction function"""
        # Convert hash to integer and reduce
        hash_int = int(hash_value, 16)
        reduced = (hash_int + position) % 1000000000  # Limit to reasonable size
        
        # Convert to string
        return str(reduced).zfill(8)
    
    def add_to_table(self, start_password, end_hash):
        """Add chain to rainbow table"""
        self.table[end_hash] = start_password
    
    def lookup(self, target_hash):
        """Look up hash in rainbow table"""
        if target_hash in self.table:
            return self.table[target_hash]
        return None
