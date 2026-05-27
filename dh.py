import random
import hashlib
import os
import math


def is_prime_miller_rabin(n, k=20):
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    witnesses = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for a in witnesses:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_smooth_prime(bits=512, smooth_bound=2**23):

    sieve = [True] * (smooth_bound + 1)
    sieve[0] = sieve[1] = False
    for i in range(2, int(math.isqrt(smooth_bound)) + 1):
        if sieve[i]:
            for j in range(i*i, smooth_bound + 1, i):
                sieve[j] = False
    small_primes = [i for i in range(2, smooth_bound + 1) if sieve[i]]
    
    print(f"  Using {len(small_primes)} small primes up to {smooth_bound}")

    attempts = 0
    while attempts < 100000:
        attempts += 1

        p_minus_1 = 2
        factors = {2: 1}

        # Add random small prime factors with exponents 1-2
        while p_minus_1.bit_length() < bits - 10:
            sp = small_primes[random.randint(0, len(small_primes) - 1)]
            exp = random.randint(1, 2)
            p_minus_1 *= sp ** exp
            factors[sp] = factors.get(sp, 0) + exp

        if p_minus_1.bit_length() > bits + 2:
            continue

        # Fine-tune to exact bit length
        while p_minus_1.bit_length() < bits:
            sp = small_primes[random.randint(0, min(len(small_primes)-1, 500))]
            p_minus_1 *= sp
            factors[sp] = factors.get(sp, 0) + 1

        if p_minus_1.bit_length() != bits:
            continue

        p = p_minus_1 + 1

        if is_prime_miller_rabin(p):
            print(f"  Found smooth prime after {attempts} attempts")
            print(f"  p has {p.bit_length()} bits")
            print(f"  p-1 has {len(factors)} distinct prime factors")
            print(f"  Largest factor of p-1: {max(factors.keys())}")
            return p, factors

    raise RuntimeError(f"Failed to generate smooth prime after {attempts} attempts")


def find_generator(p, factors_of_p_minus_1):
    distinct_primes = list(factors_of_p_minus_1.keys())
    
    for candidate in range(2, min(p, 1000)):
        is_gen = True
        for q in distinct_primes:
            if pow(candidate, (p - 1) // q, p) == 1:
                is_gen = False
                break
        if is_gen:
            return candidate
    
    for _ in range(10000):
        candidate = random.randrange(2, p)
        is_gen = True
        for q in distinct_primes:
            if pow(candidate, (p - 1) // q, p) == 1:
                is_gen = False
                break
        if is_gen:
            return candidate
    raise RuntimeError("No generator found")


class AEGISDH:

    def __init__(self, bits=512):
        self.bits = bits
        self.p = None
        self.g = None
        self.private_key = None
        self.public_key = None
        self._factors = None
        self._setup()

    def _setup(self):
        print("[AEGIS] Generating smooth prime...")
        self.p, self._factors = generate_smooth_prime(bits=self.bits, smooth_bound=2**23)
        
        print("[AEGIS] Finding generator...")
        self.g = find_generator(self.p, self._factors)
        
        self.private_key = random.randrange(2, self.p - 1)
        self.public_key = pow(self.g, self.private_key, self.p)
        
        print(f"[AEGIS] Setup complete")
        print(f"  p bits: {self.p.bit_length()}")
        print(f"  g: {self.g}")
        print(f"  Number of distinct factors of p-1: {len(self._factors)}")
        print(f"  Largest factor of p-1: {max(self._factors.keys())}")

    def get_params(self):
        return {
            "p": self.p,
            "g": self.g,
            "bits": self.bits
        }

    def get_public_key(self):
        return self.public_key

    def compute_shared_secret(self, client_public_key):
        if not (1 < client_public_key < self.p):
            raise ValueError("Invalid public key")
        return pow(client_public_key, self.private_key, self.p)

    def derive_key(self, shared_secret):
        secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')
        return hashlib.sha256(secret_bytes).digest()


class SimpleEncryptor:

    @staticmethod
    def encrypt(key, plaintext, iv):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        keystream = b""
        counter = 0
        while len(keystream) < len(plaintext):
            block = hashlib.sha256(key + iv + counter.to_bytes(4, 'big')).digest()
            keystream += block
            counter += 1
        keystream = keystream[:len(plaintext)]
        return bytes(a ^ b for a, b in zip(plaintext, keystream))

    @staticmethod
    def decrypt(key, ciphertext, iv):
        return SimpleEncryptor.encrypt(key, ciphertext, iv)
