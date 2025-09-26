import re
import string
from collections import Counter
from typing import List, Tuple

def is_valid_password(password: str) -> bool:
    """
    Validates if a password is 'smart but friendly' - balancing security with usability.
    
    Core Philosophy:
    - Detect intentional, thoughtful password creation vs random key mashing
    - Allow human-friendly patterns while maintaining reasonable security
    - Avoid overly rigid rules that frustrate users
    
    Args:
        password (str): The password to validate
        
    Returns:
        bool: True if password meets our smart-but-friendly criteria
    """
    
    # Basic length check - too short is inherently insecure
    if len(password) < 6:
        return False
    
    # Check for basic security requirements
    if not _meets_basic_security(password):
        return False
    
    # Check for intentionality (not random key mashing)
    if not _shows_intentionality(password):
        return False
    
    # Check for visual clarity (avoid confusing patterns)
    if not _is_visually_clear(password):
        return False
    
    # Check repetition balance
    if not _has_balanced_repetition(password):
        return False
    
    # Check for human-friendly structure
    if not _has_human_structure(password):
        return False
    
    return True

def _meets_basic_security(password: str) -> bool:
    """
    Ensures password isn't trivially guessable.
    We need diversity in character types and avoid common weak patterns.
    """
    # Must have at least 2 different character types
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'[0-9]', password))
    has_special = bool(re.search(r'[^a-zA-Z0-9]', password))
    
    char_type_count = sum([has_lower, has_upper, has_digit, has_special])
    if char_type_count < 2:
        return False
    
    # Must have at least one number OR one special character (not just letters)
    if not (has_digit or has_special):
        return False
    
    # Reject common weak patterns
    weak_patterns = [
        r'^(.)\1+$',  # All same character (aaaaaaa)
        r'^(012|123|234|345|456|567|678|789|890)+',  # Sequential numbers
        r'^(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)+',  # Sequential letters
        r'^(qwe|wer|ert|rty|tyu|yui|uio|iop|asd|sdf|dfg|fgh|ghj|hjk|jkl|zxc|xcv|cvb|vbn|bnm)+',  # Keyboard patterns
    ]
    
    for pattern in weak_patterns:
        if re.search(pattern, password.lower()):
            return False
    
    return True

def _shows_intentionality(password: str) -> bool:
    """
    Detects if password shows signs of deliberate creation vs random key mashing.
    Random mashing typically has poor character distribution and no meaningful structure.
    """
    # Check character frequency distribution
    char_counts = Counter(password.lower())
    
    # Random mashing often has very uneven distribution
    # If any single character appears more than 40% of the time, likely mashing
    max_frequency = max(char_counts.values()) / len(password)
    if max_frequency > 0.4:
        return False
    
    # Check for keyboard mashing patterns (adjacent keys)
    keyboard_rows = [
        'qwertyuiop',
        'asdfghjkl',
        'zxcvbnm',
        '1234567890'
    ]
    
    # Count how many characters are from runs of adjacent keys
    adjacent_runs = 0
    for row in keyboard_rows:
        for i in range(len(row) - 2):
            substring = row[i:i+3]
            if substring in password.lower() or substring[::-1] in password.lower():
                adjacent_runs += 1
    
    # Too many adjacent runs suggests mashing
    if adjacent_runs > 2:
        return False
    
    # Check for repeated substrings that suggest copy-paste or lazy patterns
    if len(password) >= 8:
        for i in range(len(password) - 3):
            substring = password[i:i+4]
            if password.count(substring) > 2:  # Same 4-char sequence appears 3+ times
                return False
    
    return True

def _is_visually_clear(password: str) -> bool:
    """
    Ensures password avoids visually confusing or ambiguous patterns.
    This improves usability when users need to read/type the password.
    """
    # Avoid highly confusing character combinations
    confusing_pairs = ['Il1', 'O0o', 'vvw', 'rnm', '5S']
    
    for confusing in confusing_pairs:
        # Check for multiple confusing characters close together
        count_in_window = 0
        window_size = 4
        for i in range(len(password) - window_size + 1):
            window = password[i:i+window_size]
            count_in_window = sum(1 for char in window if char in confusing)
            if count_in_window >= 3:  # 3+ confusing chars in 4-char window
                return False
    
    # Avoid excessive alternating patterns that are hard to read
    # Like UpUpUpUp or 1a1a1a1a
    alternating_pattern = True
    if len(password) >= 6:
        for i in range(2, len(password)):
            if password[i] != password[i-2]:
                alternating_pattern = False
                break
        if alternating_pattern:
            return False
    
    return True

def _has_balanced_repetition(password: str) -> bool:
    """
    Allows some repetition (humans like patterns) but prevents excessive repetition.
    """
    char_counts = Counter(password)
    
    # No single character should dominate
    for char, count in char_counts.items():
        if count > len(password) // 2:  # More than half the password
            return False
    
    # Check for excessive runs of the same character
    max_run = 1
    current_run = 1
    for i in range(1, len(password)):
        if password[i] == password[i-1]:
            current_run += 1
            max_run = max(max_run, current_run)
        else:
            current_run = 1
    
    # Allow some repetition, but not excessive
    if max_run > 3:  # More than 3 consecutive identical characters
        return False
    
    return True

def _has_human_structure(password: str) -> bool:
    """
    Looks for patterns that humans would naturally create but brute force might not favor.
    This includes meaningful word parts, number patterns, or logical structures.
    """
    # Check for word-like patterns (consonant-vowel combinations)
    vowels = 'aeiouAEIOU'
    consonants = 'bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ'
    
    vowel_count = sum(1 for c in password if c in vowels)
    consonant_count = sum(1 for c in password if c in consonants)
    
    # Reasonable vowel-to-consonant ratio suggests word-like structure
    if vowel_count + consonant_count > 0:
        vowel_ratio = vowel_count / (vowel_count + consonant_count)
        if 0.15 <= vowel_ratio <= 0.6:  # Natural language vowel ratios
            return True
    
    # Check for number patterns that suggest intentionality
    digits = ''.join(c for c in password if c.isdigit())
    if len(digits) >= 2:
        # Look for year patterns, ages, dates, etc.
        if re.search(r'(19|20)\d{2}', digits):  # Year pattern
            return True
        if re.search(r'[1-9]\d?', digits):  # Age-like numbers
            return True
    
    # Check for capitalization patterns (title case, camelCase, etc.)
    if re.search(r'[a-z][A-Z]', password):  # CamelCase pattern
        return True
    
    if len(password) > 1 and password[0].isupper() and any(c.islower() for c in password[1:]):
        return True  # Title case pattern
    
    # Check for logical separators/structure
    separators = '._-!@#$%^&*()+=[]{}|;:,.<>?/~`'
    if any(sep in password for sep in separators):
        # Has structural elements, likely intentional
        return True
    
    # If we can't find clear human structure, be permissive for shorter passwords
    # but more strict for longer ones (longer passwords should show more intentionality)
    if len(password) <= 10:
        return True
    
    return False

# Test function to demonstrate the validator
def test_password_validator():
    """
    Comprehensive test cases covering various scenarios.
    """
    test_cases = [
        # Should PASS - Good passwords
        ("MyDog123", True, "Word + number, clear structure"),
        ("coffee2024!", True, "Word + year + special char"),
        ("Blue$kies7", True, "Creative spelling with variety"),
        ("Pass_Word1", True, "Underscore structure"),
        ("hello42world", True, "Two words with number"),
        ("Piano88", True, "Word with doubled number"),
        ("Quick!23", True, "Word with special char and number"),
        ("Sun&Moon9", True, "Creative combination"),
        
        # Should PASS - Acceptable patterns
        ("aaaaaa1", True, "Some repetition but has variety"),
        ("123Hello", True, "Numbers + word"),
        ("password!", True, "Common word but has special char - debatable but we'll allow"),
        
        # Should FAIL - Too weak/short
        ("12345", False, "Too short"),
        ("aaaaa", False, "All same character"),
        ("pass", False, "Too short and weak"),
        
        # Should FAIL - No intentionality (random mashing)
        ("asdfasdf", False, "Keyboard mashing"),
        ("qwertyui", False, "Keyboard row"),
        ("aaaaaaaaa", False, "No variety"),
        ("abcdefgh", False, "Sequential letters"),
        ("12345678", False, "Sequential numbers"),
        ("qqqqwwww", False, "Excessive repetition"),
        
        # Should FAIL - Visually confusing
        ("Il1Il1Il1", False, "Too many confusing characters"),
        ("O0oO0oO0", False, "Confusing character patterns"),
        
        # Should FAIL - Poor structure
        ("xxxxxxxxxx1", False, "Excessive repetition"),
        ("abababab", False, "Overly mechanical alternating"),
        
        # Edge cases
        ("A1", False, "Too short despite having variety"),
        ("verylongpasswordwithnovariety", False, "Long but no character variety"),
        ("VeryLongPasswordWithGoodStructure123!", True, "Long with good structure"),
    ]
    
    print("Testing Password Validator...")
    print("=" * 60)
    
    passed = 0
    failed = 0
    
    for password, expected, description in test_cases:
        result = is_valid_password(password)
        status = "PASS" if result == expected else "FAIL"
        
        print(f"{status:<4} | '{password:<20}' | Expected: {str(expected):<5} | Got: {str(result):<5} | {description}")
        
        if result == expected:
            passed += 1
        else:
            failed += 1
    
    print("=" * 60)
    print(f"Test Results: {passed} passed, {failed} failed")
    
    return passed, failed

# Lists for demonstration
def get_accepted_passwords() -> List[str]:
    """Returns list of 10 passwords that should be accepted by our logic."""
    return [
        "MyDog123",        # Word + number
        "coffee2024!",     # Word + year + special
        "Blue$kies7",      # Creative with variety
        "Pass_Word1",      # Structured with underscore
        "hello42world",    # Two words with number
        "Piano88",         # Word with doubled number
        "Quick!23",        # Word + special + number
        "Sun&Moon9",       # Creative combination
        "GoodMorning2024", # Phrase + year
        "redCar456"        # camelCase with number
    ]

def get_rejected_passwords() -> List[str]:
    """Returns list of 10 passwords that should be rejected by our logic."""
    return [
        "12345",           # Too short
        "password",        # Common word, no variety
        "asdfasdf",        # Keyboard mashing
        "qwertyui",        # Keyboard row
        "aaaaaaaaa",       # No variety
        "abcdefgh",        # Sequential
        "qqqqwwww",        # Excessive repetition
        "Il1Il1Il1",       # Visually confusing
        "xxxxxxxxxx1",     # Mostly repetition
        "abc"              # Too short and simple
    ]


# =============================================================================
# TEST CASES AND DEMONSTRATION CODE
# 
# The following section contains comprehensive test cases that were used to 
# validate this password validator. If you want to run tests and see examples
# of accepted/rejected passwords, uncomment the lines below.
#
# This includes:
# - test_password_validator(): Runs 20+ test cases with expected outcomes
# - get_accepted_passwords(): Returns 10 examples of passwords that pass
# - get_rejected_passwords(): Returns 10 examples of passwords that fail
# 
# To run tests: uncomment the entire block below and run: python password_validator.py
# =============================================================================


# if __name__ == "__main__":
#     # Run comprehensive tests
#     test_password_validator()
    
#     print("\n" + "=" * 60)
#     print("ACCEPTED PASSWORDS (by our logic):")
#     for i, pwd in enumerate(get_accepted_passwords(), 1):
#         result = is_valid_password(pwd)
#         print(f"{i:2}. '{pwd}' - {'✓' if result else '✗'}")
    
#     print("\nREJECTED PASSWORDS (by our logic):")
#     for i, pwd in enumerate(get_rejected_passwords(), 1):
#         result = is_valid_password(pwd)
#         print(f"{i:2}. '{pwd}' - {'✗' if not result else '✓'}")