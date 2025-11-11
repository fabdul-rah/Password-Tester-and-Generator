# Research Citations for Password Strength Tester & Generator

This document provides academic and industry research citations that inform the password strength testing algorithm and secure password generation methods used in this application.

## Primary Research Papers

### 1. Password Strength Estimation

**Jha, P., et al. (2025). "Adversarial Machine Learning for Robust Password Strength Estimation."**  
arXiv preprint arXiv:2506.00373  
Available at: https://arxiv.org/abs/2506.00373

*This paper explores adversarial machine learning techniques to improve password strength estimation, providing insights into robust evaluation methods that resist gaming by users.*

### 2. Data-Driven Password Recommendations

**"Improving Users' Passwords with DPAR: a Data-driven Password Recommendation System" (2024).**  
arXiv preprint  
Available at: https://arxiv.org/abs/2406.03423

*This research suggests specific tweaks to enhance password strength while maintaining memorability, informing our feedback system that provides actionable recommendations.*

### 3. Password Creation Policies

**Weir, M., et al. (2010). "Testing Metrics for Password Creation Policies by Attacking Large Sets of Revealed Passwords."**  
National Institute of Justice  
Available at: https://nij.ojp.gov/library/publications/testing-metrics-password-creation-policies-attacking-large-sets-revealed

*This study evaluates password creation policies by analyzing real-world password datasets, informing our pattern detection algorithms for common weak passwords and patterns.*

### 4. Password Strength Meters Impact

**Ur, B., et al. (2012). "How Does Your Password Measure Up? The Effect of Strength Meters on Password Creation."**  
USENIX Security Symposium  
Available at: https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/ur

*This research examines how password strength meters influence user behavior, supporting our design decision to provide clear, actionable feedback.*

## Industry Standards & Guidelines

### 5. NIST Digital Identity Guidelines

**Grassi, P. A., et al. (2017). "Digital Identity Guidelines: Authentication and Lifecycle Management."**  
NIST Special Publication 800-63B  
National Institute of Standards and Technology  
Available at: https://pages.nist.gov/800-63-3/sp800-63b.html

*Key recommendations implemented:*
- Minimum password length of 8 characters (with 12+ recommended for high-security scenarios)
- Emphasis on password length over complexity requirements
- Avoidance of common passwords and dictionary words
- Use of cryptographically secure random number generators

### 6. NIST Password Guidelines Updates (2020)

**"NIST Password Guidelines: The Definitive Guide" (2020).**  
Updated recommendations emphasize:
- Longer passwords (12+ characters) over complex character requirements
- Entropy-based strength measurement
- Protection against common password attacks

## Cryptographic Security

### 7. Secure Random Number Generation

**Chen, A. C. H. (2025). "Secure Password Generator Based on Secure Pseudo-Random Number Generator."**  
arXiv preprint arXiv:2509.02578  
Available at: https://arxiv.org/abs/2509.02578

*This paper validates the use of cryptographically secure pseudo-random number generators (CSPRNG) for password generation, which we implement using the Web Crypto API's `crypto.getRandomValues()`.*

## Entropy Calculation

### 8. Information Theory for Password Strength

**Shannon, C. E. (1948). "A Mathematical Theory of Communication."**  
Bell System Technical Journal, 27(3), 379-423.

*The foundational entropy calculation used in our strength tester is based on Shannon entropy:*
```
Entropy = length × log₂(charset_size)
```

This measures the actual randomness and unpredictability of a password in bits.

## Common Password Lists

### 9. RockYou Password Dataset

**"RockYou Password Dataset Analysis"**  
The RockYou breach (2009) revealed millions of real-world passwords, informing our common password detection list. Our implementation includes the most frequently used weak passwords from this and similar datasets.

## Implementation References

### 10. Web Crypto API

**"Web Cryptography API" (2021).**  
W3C Recommendation  
Available at: https://www.w3.org/TR/WebCryptoAPI/

*Our password generator uses `crypto.getRandomValues()` as specified in the Web Crypto API standard for cryptographically secure random number generation in browsers.*

## Additional Resources

### Password Security Best Practices

- **OWASP Password Storage Cheat Sheet**: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- **CISA Password Guidelines**: Cybersecurity and Infrastructure Security Agency recommendations for password security

## Algorithm Components

### Entropy Calculation
Based on Shannon entropy, our implementation calculates:
- Character set size based on character types used (uppercase: 26, lowercase: 26, numbers: 10, symbols: 33)
- Total entropy = password_length × log₂(total_charset_size)

### Pattern Detection
Our pattern detection algorithm identifies:
- Sequential characters (abc, 123, etc.)
- Repeated characters (aaa, 111, etc.)
- Keyboard patterns (qwerty, asdf, etc.)
- Common passwords from known breach databases

### Strength Scoring
The strength scoring system combines:
1. Length scoring (8+ = good, 12+ = excellent, 16+ = optimal)
2. Character variety (4 types = maximum points)
3. Entropy calculation (60+ bits = high security)
4. Pattern penalties (reduces score for weak patterns)

## Citation Format for Academic Use

If citing this application in academic work, you may use:

```
Password Strength Tester & Generator (2025). 
Based on research from:
- Jha et al. (2025) - Adversarial ML for password strength estimation
- NIST SP 800-63B (2017) - Digital Identity Guidelines
- Weir et al. (2010) - Password creation policy metrics
- Ur et al. (2012) - Strength meter impact on user behavior
```

## Notes

- All password processing occurs client-side using established cryptographic standards
- No passwords are transmitted or stored
- The implementation follows NIST and industry best practices for password security
- Entropy calculations provide objective measures of password strength
- Pattern detection helps identify passwords vulnerable to dictionary and brute-force attacks

