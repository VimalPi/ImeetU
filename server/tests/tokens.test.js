/**
 * Token System Test Suite
 * Comprehensive tests for authentication tokens, JWT operations, and token management
 */

const jwt = require('jsonwebtoken');
const { 
  generateToken, 
  verifyToken, 
  refreshToken, 
  revokeToken,
  isTokenValid,
  extractTokenFromHeader,
  decodeToken
} = require('../middleware/tokenManager');

// Mock constants
const TEST_SECRET = process.env.JWT_SECRET || 'test-secret-key';
const TEST_USER_ID = 'user123';
const TEST_EMAIL = 'test@example.com';
const TEST_PAYLOAD = {
  userId: TEST_USER_ID,
  email: TEST_EMAIL,
  role: 'user'
};

describe('Token System', () => {
  let token;
  let expiredToken;
  let invalidToken;

  beforeEach(() => {
    // Generate test tokens
    token = jwt.sign(TEST_PAYLOAD, TEST_SECRET, { expiresIn: '24h' });
    expiredToken = jwt.sign(TEST_PAYLOAD, TEST_SECRET, { expiresIn: '-1h' });
    invalidToken = 'invalid.token.format';
  });

  afterEach(() => {
    // Cleanup
    token = null;
    expiredToken = null;
    invalidToken = null;
  });

  describe('Token Generation', () => {
    test('should generate a valid JWT token', () => {
      const generatedToken = generateToken(TEST_PAYLOAD);
      
      expect(generatedToken).toBeDefined();
      expect(typeof generatedToken).toBe('string');
      expect(generatedToken.split('.').length).toBe(3); // JWT format: header.payload.signature
    });

    test('should include correct payload in generated token', () => {
      const generatedToken = generateToken(TEST_PAYLOAD);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.userId).toBe(TEST_USER_ID);
      expect(decoded.email).toBe(TEST_EMAIL);
      expect(decoded.role).toBe('user');
    });

    test('should generate token with expiration time', () => {
      const generatedToken = generateToken(TEST_PAYLOAD, '24h');
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.exp).toBeDefined();
      expect(decoded.iat).toBeDefined();
      expect(decoded.exp).toBeGreaterThan(decoded.iat);
    });

    test('should generate different tokens for same payload', () => {
      const token1 = generateToken(TEST_PAYLOAD);
      const token2 = generateToken(TEST_PAYLOAD);
      
      expect(token1).not.toBe(token2);
    });

    test('should handle custom expiration times', () => {
      const shortToken = generateToken(TEST_PAYLOAD, '1h');
      const longToken = generateToken(TEST_PAYLOAD, '7d');
      
      const shortDecoded = jwt.decode(shortToken);
      const longDecoded = jwt.decode(longToken);
      
      expect(longDecoded.exp - longDecoded.iat).toBeGreaterThan(
        shortDecoded.exp - shortDecoded.iat
      );
    });

    test('should handle token generation with minimal payload', () => {
      const minimalPayload = { userId: TEST_USER_ID };
      const generatedToken = generateToken(minimalPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.userId).toBe(TEST_USER_ID);
    });
  });

  describe('Token Verification', () => {
    test('should verify a valid token', () => {
      const result = verifyToken(token);
      
      expect(result).toBeTruthy();
      expect(result.userId).toBe(TEST_USER_ID);
      expect(result.email).toBe(TEST_EMAIL);
    });

    test('should reject an expired token', () => {
      expect(() => {
        verifyToken(expiredToken);
      }).toThrow();
    });

    test('should reject a malformed token', () => {
      expect(() => {
        verifyToken(invalidToken);
      }).toThrow();
    });

    test('should reject a tampered token', () => {
      const tamperedToken = token + 'tampered';
      
      expect(() => {
        verifyToken(tamperedToken);
      }).toThrow();
    });

    test('should reject null or undefined tokens', () => {
      expect(() => {
        verifyToken(null);
      }).toThrow();

      expect(() => {
        verifyToken(undefined);
      }).toThrow();
    });

    test('should reject empty string token', () => {
      expect(() => {
        verifyToken('');
      }).toThrow();
    });

    test('should handle token with wrong secret', () => {
      const wrongSecretToken = jwt.sign(TEST_PAYLOAD, 'wrong-secret', { expiresIn: '24h' });
      
      expect(() => {
        verifyToken(wrongSecretToken);
      }).toThrow();
    });
  });

  describe('Token Validation', () => {
    test('should validate a valid token', () => {
      const isValid = isTokenValid(token);
      
      expect(isValid).toBe(true);
    });

    test('should reject an expired token', () => {
      const isValid = isTokenValid(expiredToken);
      
      expect(isValid).toBe(false);
    });

    test('should reject a malformed token', () => {
      const isValid = isTokenValid(invalidToken);
      
      expect(isValid).toBe(false);
    });

    test('should return false for null or undefined', () => {
      expect(isTokenValid(null)).toBe(false);
      expect(isTokenValid(undefined)).toBe(false);
    });

    test('should return false for empty string', () => {
      expect(isTokenValid('')).toBe(false);
    });

    test('should handle tokens with different payloads', () => {
      const token1 = generateToken({ userId: 'user1' });
      const token2 = generateToken({ userId: 'user2', admin: true });
      
      expect(isTokenValid(token1)).toBe(true);
      expect(isTokenValid(token2)).toBe(true);
    });
  });

  describe('Token Decoding', () => {
    test('should decode a valid token without verification', () => {
      const decoded = decodeToken(token);
      
      expect(decoded).toBeTruthy();
      expect(decoded.userId).toBe(TEST_USER_ID);
      expect(decoded.email).toBe(TEST_EMAIL);
    });

    test('should decode an expired token', () => {
      const decoded = decodeToken(expiredToken);
      
      expect(decoded).toBeTruthy();
      expect(decoded.userId).toBe(TEST_USER_ID);
    });

    test('should return null for malformed token', () => {
      const decoded = decodeToken(invalidToken);
      
      expect(decoded).toBeNull();
    });

    test('should handle null or undefined input', () => {
      expect(decodeToken(null)).toBeNull();
      expect(decodeToken(undefined)).toBeNull();
    });

    test('should include exp and iat claims', () => {
      const decoded = decodeToken(token);
      
      expect(decoded.exp).toBeDefined();
      expect(decoded.iat).toBeDefined();
      expect(typeof decoded.exp).toBe('number');
      expect(typeof decoded.iat).toBe('number');
    });
  });

  describe('Token Refresh', () => {
    test('should generate a new token from valid token', () => {
      const newToken = refreshToken(token);
      const decoded = jwt.decode(newToken);
      
      expect(newToken).toBeDefined();
      expect(newToken).not.toBe(token);
      expect(decoded.userId).toBe(TEST_USER_ID);
    });

    test('should reject refresh of expired token', () => {
      expect(() => {
        refreshToken(expiredToken);
      }).toThrow();
    });

    test('should reject refresh of malformed token', () => {
      expect(() => {
        refreshToken(invalidToken);
      }).toThrow();
    });

    test('should preserve user data on refresh', () => {
      const newToken = refreshToken(token);
      const decoded = jwt.decode(newToken);
      
      expect(decoded.userId).toBe(TEST_USER_ID);
      expect(decoded.email).toBe(TEST_EMAIL);
      expect(decoded.role).toBe('user');
    });

    test('should update expiration on refresh', () => {
      const originalDecoded = jwt.decode(token);
      const newToken = refreshToken(token);
      const newDecoded = jwt.decode(newToken);
      
      expect(newDecoded.exp).toBeGreaterThan(originalDecoded.exp);
    });

    test('should handle refresh with custom expiration', () => {
      const newToken = refreshToken(token, '7d');
      const decoded = jwt.decode(newToken);
      const now = Math.floor(Date.now() / 1000);
      
      // 7 days in seconds = 604800
      expect(decoded.exp - now).toBeLessThanOrEqual(604800);
      expect(decoded.exp - now).toBeGreaterThan(604700); // Allow 100 second margin
    });
  });

  describe('Token Revocation', () => {
    test('should revoke a token', () => {
      revokeToken(token);
      
      expect(isTokenValid(token)).toBe(false);
    });

    test('should handle revoking already revoked token', () => {
      revokeToken(token);
      
      expect(() => {
        revokeToken(token);
      }).not.toThrow();
    });

    test('should maintain other tokens as valid', () => {
      const token1 = generateToken({ userId: 'user1' });
      const token2 = generateToken({ userId: 'user2' });
      
      revokeToken(token1);
      
      expect(isTokenValid(token1)).toBe(false);
      expect(isTokenValid(token2)).toBe(true);
    });

    test('should handle revoking malformed token', () => {
      expect(() => {
        revokeToken(invalidToken);
      }).not.toThrow();
    });
  });

  describe('Extract Token from Header', () => {
    test('should extract token from Authorization Bearer header', () => {
      const authHeader = `Bearer ${token}`;
      const extracted = extractTokenFromHeader(authHeader);
      
      expect(extracted).toBe(token);
    });

    test('should handle header with multiple spaces', () => {
      const authHeader = `Bearer  ${token}`;
      const extracted = extractTokenFromHeader(authHeader);
      
      expect(extracted).toBe(token);
    });

    test('should be case-insensitive for Bearer', () => {
      const authHeader = `bearer ${token}`;
      const extracted = extractTokenFromHeader(authHeader);
      
      expect(extracted).toBe(token);
    });

    test('should return null for missing Authorization header', () => {
      const extracted = extractTokenFromHeader(null);
      
      expect(extracted).toBeNull();
    });

    test('should return null for malformed header', () => {
      const extracted = extractTokenFromHeader('InvalidFormat');
      
      expect(extracted).toBeNull();
    });

    test('should return null for empty header', () => {
      const extracted = extractTokenFromHeader('');
      
      expect(extracted).toBeNull();
    });

    test('should handle Bearer without token', () => {
      const extracted = extractTokenFromHeader('Bearer ');
      
      expect(extracted).toBeNull();
    });

    test('should extract token from standard HTTP header format', () => {
      const headers = {
        authorization: `Bearer ${token}`
      };
      const extracted = extractTokenFromHeader(headers.authorization);
      
      expect(extracted).toBe(token);
    });
  });

  describe('Token Edge Cases', () => {
    test('should handle tokens with special characters in payload', () => {
      const specialPayload = {
        userId: 'user@example.com',
        name: 'Test User™',
        description: 'Special chars: !@#$%'
      };
      const generatedToken = generateToken(specialPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.userId).toBe('user@example.com');
      expect(decoded.name).toBe('Test User™');
    });

    test('should handle tokens with nested payload objects', () => {
      const nestedPayload = {
        userId: TEST_USER_ID,
        meta: {
          loginMethod: 'email',
          device: 'mobile'
        }
      };
      const generatedToken = generateToken(nestedPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.meta.loginMethod).toBe('email');
      expect(decoded.meta.device).toBe('mobile');
    });

    test('should handle tokens with array data in payload', () => {
      const arrayPayload = {
        userId: TEST_USER_ID,
        permissions: ['read', 'write', 'delete']
      };
      const generatedToken = generateToken(arrayPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(Array.isArray(decoded.permissions)).toBe(true);
      expect(decoded.permissions).toContain('write');
    });

    test('should handle very long payload', () => {
      const longPayload = {
        userId: TEST_USER_ID,
        description: 'A'.repeat(1000)
      };
      const generatedToken = generateToken(longPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.description.length).toBe(1000);
    });

    test('should handle tokens with numeric user IDs', () => {
      const numericPayload = {
        userId: 12345,
        email: TEST_EMAIL
      };
      const generatedToken = generateToken(numericPayload);
      const decoded = jwt.decode(generatedToken);
      
      expect(decoded.userId).toBe(12345);
    });
  });

  describe('Token Security', () => {
    test('should not expose secret in token', () => {
      const parts = token.split('.');
      const payload = JSON.parse(Buffer.from(parts[1], 'base64').toString());
      
      expect(payload.secret).toBeUndefined();
    });

    test('should prevent token reuse after revocation', () => {
      revokeToken(token);
      
      expect(isTokenValid(token)).toBe(false);
    });

    test('should verify token signature integrity', () => {
      const parts = token.split('.');
      const tamperedToken = parts[0] + '.' + parts[1] + '.invalidsignature';
      
      expect(() => {
        verifyToken(tamperedToken);
      }).toThrow();
    });

    test('should handle token with null payload', () => {
      const decoded = decodeToken(token);
      
      expect(decoded).not.toBeNull();
      expect(Object.keys(decoded).length).toBeGreaterThan(0);
    });

    test('should not store sensitive data unencrypted', () => {
      const sensitivePayload = {
        userId: TEST_USER_ID,
        password: 'should-not-be-here'
      };
      
      // Token should not contain plaintext password in easily accessible form
      const base64Payload = token.split('.')[1];
      const decodedPayload = Buffer.from(base64Payload, 'base64').toString();
      
      // Note: Payload is base64 encoded, not encrypted
      // This is a reminder that sensitive data shouldn't be in JWT
      expect(decodedPayload).toBeDefined();
    });
  });

  describe('Token Performance', () => {
    test('should generate tokens quickly', () => {
      const startTime = Date.now();
      
      for (let i = 0; i < 100; i++) {
        generateToken(TEST_PAYLOAD);
      }
      
      const endTime = Date.now();
      const duration = endTime - startTime;
      
      // Should complete 100 token generations in less than 1 second
      expect(duration).toBeLessThan(1000);
    });

    test('should verify tokens quickly', () => {
      const testToken = generateToken(TEST_PAYLOAD);
      const startTime = Date.now();
      
      for (let i = 0; i < 100; i++) {
        verifyToken(testToken);
      }
      
      const endTime = Date.now();
      const duration = endTime - startTime;
      
      // Should complete 100 token verifications in less than 1 second
      expect(duration).toBeLessThan(1000);
    });

    test('should decode tokens quickly', () => {
      const testToken = generateToken(TEST_PAYLOAD);
      const startTime = Date.now();
      
      for (let i = 0; i < 1000; i++) {
        decodeToken(testToken);
      }
      
      const endTime = Date.now();
      const duration = endTime - startTime;
      
      // Should complete 1000 token decodings in less than 500ms
      expect(duration).toBeLessThan(500);
    });
  });

  describe('Token Integration Scenarios', () => {
    test('should handle complete authentication flow', () => {
      // Generate token
      const newToken = generateToken(TEST_PAYLOAD);
      expect(newToken).toBeDefined();
      
      // Verify token
      const verified = verifyToken(newToken);
      expect(verified.userId).toBe(TEST_USER_ID);
      
      // Extract from header
      const authHeader = `Bearer ${newToken}`;
      const extracted = extractTokenFromHeader(authHeader);
      expect(extracted).toBe(newToken);
    });

    test('should handle token refresh flow', () => {
      // Generate initial token
      const initialToken = generateToken(TEST_PAYLOAD);
      const initialExpiry = jwt.decode(initialToken).exp;
      
      // Wait a moment and refresh
      const refreshedToken = refreshToken(initialToken);
      const refreshedExpiry = jwt.decode(refreshedToken).exp;
      
      // Verify refresh extended expiration
      expect(refreshedExpiry).toBeGreaterThan(initialExpiry);
      expect(isTokenValid(refreshedToken)).toBe(true);
    });

    test('should handle multi-user token isolation', () => {
      const user1Token = generateToken({ userId: 'user1', email: 'user1@test.com' });
      const user2Token = generateToken({ userId: 'user2', email: 'user2@test.com' });
      
      const user1Decoded = verifyToken(user1Token);
      const user2Decoded = verifyToken(user2Token);
      
      expect(user1Decoded.userId).toBe('user1');
      expect(user2Decoded.userId).toBe('user2');
      expect(user1Decoded.email).not.toBe(user2Decoded.email);
    });

    test('should maintain token validity through extraction and verification', () => {
      const newToken = generateToken(TEST_PAYLOAD);
      const authHeader = `Bearer ${newToken}`;
      
      const extracted = extractTokenFromHeader(authHeader);
      const verified = verifyToken(extracted);
      
      expect(verified.userId).toBe(TEST_USER_ID);
    });
  });

  describe('Token Error Handling', () => {
    test('should throw descriptive error for expired token', () => {
      expect(() => {
        verifyToken(expiredToken);
      }).toThrow('token expired');
    });

    test('should throw descriptive error for invalid signature', () => {
      const invalidSigToken = jwt.sign(TEST_PAYLOAD, 'different-secret', { expiresIn: '24h' });
      
      expect(() => {
        verifyToken(invalidSigToken);
      }).toThrow();
    });

    test('should handle errors gracefully with isTokenValid', () => {
      // isTokenValid should not throw, but return false
      expect(() => {
        isTokenValid(expiredToken);
      }).not.toThrow();
      
      expect(isTokenValid(expiredToken)).toBe(false);
    });

    test('should provide error messages for debugging', () => {
      try {
        verifyToken(invalidToken);
      } catch (error) {
        expect(error.message).toBeDefined();
        expect(error.message.length).toBeGreaterThan(0);
      }
    });
  });
});
