# The protocol layer uses BouncyCastle's lightweight API (org.bouncycastle.crypto.*) and
# java.security.SecureRandom directly - no algorithm is looked up by JCE provider name - so no keep
# rules are required. Compose and AndroidX ship their own consumer rules.
#
# If a future change asks the JCE for an algorithm by name ("PBKDF2WithHmacSHA256" via BC, say), the
# provider's registration classes must then be kept explicitly.
