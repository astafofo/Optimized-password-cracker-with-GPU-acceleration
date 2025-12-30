// CUDA kernels for GPU-accelerated password cracking
// Optimized implementations for various hash algorithms

#include <stdio.h>
#include <stdint.h>
#include <string.h>

// Utility functions
__device__ uint32_t rotate_left(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32 - n));
}

__device__ uint32_t rotate_right(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

// MD5 implementation
__device__ void md5_transform(uint32_t *state, const uint8_t *block) {
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t w[16];
    
    // Copy block to message schedule
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4]) | 
               (((uint32_t)block[i*4+1]) << 8) |
               (((uint32_t)block[i*4+2]) << 16) |
               (((uint32_t)block[i*4+3]) << 24);
    }
    
    // MD5 rounds
    const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };
    
    const uint32_t r[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };
    
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (b & d) | (c & ~d);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | ~d);
            g = (7 * i) % 16;
        }
        
        uint32_t temp = d;
        d = c;
        c = b;
        b = b + rotate_left(a + f + k[i] + w[g], r[i]);
        a = temp;
    }
    
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

__device__ void md5_hash(const char* password, uint8_t* output) {
    uint32_t state[4] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476};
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
    uint32_t bit_len = strlen(password) * 8;
    for (int i = 0; i < 4; i++) {
        block[56 + i] = (bit_len >> (8 * i)) & 0xFF;
    }
    
    // Process block
    md5_transform(state, block);
    
    // Output hash
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            output[i*4 + j] = (state[i] >> (8 * j)) & 0xFF;
        }
    }
}

// SHA-1 implementation
__device__ void sha1_transform(uint32_t *state, const uint8_t *block) {
    uint32_t w[80];
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    
    // Copy block to message schedule
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4] << 24) |
               ((uint32_t)block[i*4+1] << 16) |
               ((uint32_t)block[i*4+2] << 8) |
               ((uint32_t)block[i*4+3]);
    }
    
    // Extend message schedule
    for (int i = 16; i < 80; i++) {
        w[i] = rotate_left(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }
    
    // SHA-1 rounds
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        
        uint32_t temp = rotate_left(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotate_left(b, 30);
        b = a;
        a = temp;
    }
    
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

__device__ void sha1_hash(const char* password, uint8_t* output) {
    uint32_t state[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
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
    uint32_t bit_len = strlen(password) * 8;
    for (int i = 0; i < 4; i++) {
        block[56 + i] = (bit_len >> (8 * (3-i))) & 0xFF;
    }
    
    // Process block
    sha1_transform(state, block);
    
    // Output hash
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 4; j++) {
            output[i*4 + j] = (state[i] >> (8 * (3-j))) & 0xFF;
        }
    }
}

// Main cracking kernel
__global__ void crack_passwords_kernel(
    const char* passwords,
    uint8_t* target_hash,
    uint8_t* results,
    int* found_flag,
    int num_passwords,
    int algorithm
) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    if (idx >= num_passwords || *found_flag) {
        return;
    }
    
    const char* password = &passwords[idx * 64];
    uint8_t computed_hash[64]; // Max hash size
    
    // Compute hash based on algorithm
    if (algorithm == 0) { // MD5
        md5_hash(password, computed_hash);
    } else if (algorithm == 1) { // SHA-1
        sha1_hash(password, computed_hash);
    }
    
    // Compare with target hash
    bool match = true;
    int hash_size = (algorithm == 0) ? 16 : 20; // MD5: 16, SHA-1: 20
    
    for (int i = 0; i < hash_size; i++) {
        if (computed_hash[i] != target_hash[i]) {
            match = false;
            break;
        }
    }
    
    if (match) {
        *found_flag = 1;
        // Copy the found password to results
        for (int i = 0; i < 64; i++) {
            results[i] = password[i];
        }
    }
}

// Optimized batch processing kernel
__global__ void batch_crack_kernel(
    const char* password_batch,
    uint8_t* target_hash,
    uint8_t* results,
    int* found_flag,
    int batch_size,
    int algorithm
) {
    __shared__ char shared_passwords[256][64];
    __shared__ uint8_t shared_hashes[256][20];
    __shared__ bool shared_matches[256];
    
    int tid = threadIdx.x;
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    // Load passwords into shared memory
    if (idx < batch_size) {
        for (int i = 0; i < 64; i++) {
            shared_passwords[tid][i] = password_batch[idx * 64 + i];
        }
    }
    
    __syncthreads();
    
    // Compute hashes in parallel
    if (idx < batch_size && !*found_flag) {
        if (algorithm == 0) {
            md5_hash(shared_passwords[tid], shared_hashes[tid]);
        } else if (algorithm == 1) {
            sha1_hash(shared_passwords[tid], shared_hashes[tid]);
        }
        
        // Compare with target
        int hash_size = (algorithm == 0) ? 16 : 20;
        shared_matches[tid] = true;
        
        for (int i = 0; i < hash_size; i++) {
            if (shared_hashes[tid][i] != target_hash[i]) {
                shared_matches[tid] = false;
                break;
            }
        }
    }
    
    __syncthreads();
    
    // Check for matches and set found flag
    if (idx < batch_size && shared_matches[tid] && !*found_flag) {
        *found_flag = 1;
        for (int i = 0; i < 64; i++) {
            results[i] = shared_passwords[tid][i];
        }
    }
}
