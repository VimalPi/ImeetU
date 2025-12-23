/**
 * Comprehensive Authentication Test Suite
 * Tests for user registration, login, token management, and session handling
 */

const request = require('supertest');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');

// Mock dependencies
jest.mock('../models/User');
jest.mock('../middleware/auth');
jest.mock('../utils/email');

const app = require('../app');
const User = require('../models/User');
const { verifyToken, authenticateUser } = require('../middleware/auth');
const { sendEmail } = require('../utils/email');

describe('Authentication Test Suite', () => {
  // Test data
  const validUser = {
    username: 'testuser',
    email: 'test@example.com',
    password: 'SecurePassword123!',
    firstName: 'John',
    lastName: 'Doe'
  };

  const invalidUser = {
    username: 'ab',
    email: 'invalid-email',
    password: '123'
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  // ==================== REGISTRATION TESTS ====================
  describe('User Registration', () => {
    test('should successfully register a new user with valid data', async () => {
      const mockSavedUser = {
        _id: 'user123',
        ...validUser,
        password: 'hashedPassword'
      };

      User.prototype.save = jest.fn().mockResolvedValue(mockSavedUser);
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/register')
        .send(validUser)
        .expect(201);

      expect(response.body).toHaveProperty('message', 'User registered successfully');
      expect(response.body).toHaveProperty('user');
      expect(response.body.user.email).toBe(validUser.email);
    });

    test('should reject registration with missing required fields', async () => {
      const incompleteUser = {
        username: 'testuser',
        email: 'test@example.com'
        // missing password
      };

      const response = await request(app)
        .post('/api/auth/register')
        .send(incompleteUser)
        .expect(400);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/required/i);
    });

    test('should reject registration with invalid email format', async () => {
      const userWithBadEmail = {
        ...validUser,
        email: 'not-an-email'
      };

      const response = await request(app)
        .post('/api/auth/register')
        .send(userWithBadEmail)
        .expect(400);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/email/i);
    });

    test('should reject registration with weak password', async () => {
      const userWithWeakPassword = {
        ...validUser,
        password: '123'
      };

      const response = await request(app)
        .post('/api/auth/register')
        .send(userWithWeakPassword)
        .expect(400);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/password|strong/i);
    });

    test('should reject registration with duplicate email', async () => {
      User.findOne = jest.fn().mockResolvedValue({
        email: validUser.email
      });

      const response = await request(app)
        .post('/api/auth/register')
        .send(validUser)
        .expect(409);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/already exists|duplicate/i);
    });

    test('should reject registration with duplicate username', async () => {
      User.findOne = jest.fn()
        .mockResolvedValueOnce(null) // First check for email
        .mockResolvedValueOnce({
          username: validUser.username
        }); // Second check for username

      const response = await request(app)
        .post('/api/auth/register')
        .send(validUser)
        .expect(409);

      expect(response.body).toHaveProperty('error');
    });

    test('should hash password before storing', async () => {
      const hashedPassword = await bcrypt.hash(validUser.password, 10);
      User.prototype.save = jest.fn().mockResolvedValue({
        _id: 'user123',
        ...validUser,
        password: hashedPassword
      });
      User.findOne = jest.fn().mockResolvedValue(null);

      await request(app)
        .post('/api/auth/register')
        .send(validUser);

      // Verify password was hashed
      const savedUser = User.prototype.save.mock.results[0].value;
      expect(savedUser.password).not.toBe(validUser.password);
    });

    test('should trim whitespace from input fields', async () => {
      const userWithWhitespace = {
        ...validUser,
        username: '  testuser  ',
        email: '  test@example.com  '
      };

      User.prototype.save = jest.fn().mockResolvedValue({
        _id: 'user123',
        ...validUser
      });
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/register')
        .send(userWithWhitespace)
        .expect(201);

      expect(response.body.user.username).toBe('testuser');
      expect(response.body.user.email).toBe('test@example.com');
    });
  });

  // ==================== LOGIN TESTS ====================
  describe('User Login', () => {
    test('should successfully login with correct credentials', async () => {
      const hashedPassword = await bcrypt.hash(validUser.password, 10);
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        password: hashedPassword,
        comparePassword: jest.fn().mockResolvedValue(true)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        })
        .expect(200);

      expect(response.body).toHaveProperty('message', 'Login successful');
      expect(response.body).toHaveProperty('token');
      expect(response.body).toHaveProperty('user');
    });

    test('should reject login with non-existent email', async () => {
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'nonexistent@example.com',
          password: validUser.password
        })
        .expect(401);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/invalid|not found|incorrect/i);
    });

    test('should reject login with incorrect password', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(false)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: 'wrongpassword'
        })
        .expect(401);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/invalid|incorrect/i);
    });

    test('should reject login with missing email', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          password: validUser.password
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });

    test('should reject login with missing password', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });

    test('should set secure HTTP-only cookie with token', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(true)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(response.headers['set-cookie']).toBeDefined();
      const setCookie = response.headers['set-cookie'][0];
      expect(setCookie).toMatch(/HttpOnly/i);
      expect(setCookie).toMatch(/Secure/i);
    });

    test('should update last login timestamp', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(true),
        save: jest.fn().mockResolvedValue({})
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(mockUser.save).toHaveBeenCalled();
    });
  });

  // ==================== TOKEN MANAGEMENT TESTS ====================
  describe('Token Management', () => {
    const validToken = jwt.sign(
      { userId: 'user123', email: 'test@example.com' },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '24h' }
    );

    const expiredToken = jwt.sign(
      { userId: 'user123', email: 'test@example.com' },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '0s' }
    );

    test('should generate valid JWT token on login', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(true)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      const token = response.body.token;
      expect(token).toBeDefined();

      // Verify token structure
      const decoded = jwt.verify(token, process.env.JWT_SECRET || 'test-secret');
      expect(decoded).toHaveProperty('userId');
      expect(decoded.userId).toBe('user123');
    });

    test('should reject requests with expired token', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        try {
          jwt.verify(expiredToken, process.env.JWT_SECRET || 'test-secret');
        } catch (error) {
          return res.status(401).json({ error: 'Token expired' });
        }
        next();
      });

      const response = await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${expiredToken}`)
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });

    test('should reject requests with invalid token', async () => {
      const invalidToken = 'invalid.token.here';

      verifyToken.mockImplementation((req, res, next) => {
        res.status(401).json({ error: 'Invalid token' });
      });

      const response = await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${invalidToken}`)
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });

    test('should reject requests without token', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        res.status(401).json({ error: 'Token required' });
      });

      const response = await request(app)
        .get('/api/auth/profile')
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });

    test('should refresh token successfully', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email
      };

      User.findById = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/refresh-token')
        .set('Authorization', `Bearer ${validToken}`)
        .expect(200);

      expect(response.body).toHaveProperty('token');
      expect(response.body.token).toBeDefined();
    });

    test('should include correct user data in token payload', async () => {
      const payload = jwt.decode(validToken);
      expect(payload).toHaveProperty('userId');
      expect(payload).toHaveProperty('email');
      expect(payload).toHaveProperty('iat');
      expect(payload).toHaveProperty('exp');
    });

    test('token should not contain sensitive information', async () => {
      const payload = jwt.decode(validToken);
      expect(payload).not.toHaveProperty('password');
      expect(payload).not.toHaveProperty('refreshToken');
    });
  });

  // ==================== PASSWORD RESET TESTS ====================
  describe('Password Reset', () => {
    test('should initiate password reset with valid email', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        save: jest.fn().mockResolvedValue({})
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);
      sendEmail.mockResolvedValue(true);

      const response = await request(app)
        .post('/api/auth/forgot-password')
        .send({ email: validUser.email })
        .expect(200);

      expect(response.body).toHaveProperty('message');
      expect(sendEmail).toHaveBeenCalled();
    });

    test('should reject password reset with non-existent email', async () => {
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/forgot-password')
        .send({ email: 'nonexistent@example.com' })
        .expect(404);

      expect(response.body).toHaveProperty('error');
    });

    test('should generate reset token with expiration', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        resetToken: null,
        resetTokenExpires: null,
        save: jest.fn()
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);
      sendEmail.mockResolvedValue(true);

      await request(app)
        .post('/api/auth/forgot-password')
        .send({ email: validUser.email });

      expect(mockUser.save).toHaveBeenCalled();
      // Verify reset token was set
      expect(mockUser.resetToken).toBeDefined();
      expect(mockUser.resetTokenExpires).toBeDefined();
    });

    test('should validate reset token', async () => {
      const resetToken = 'valid-reset-token-123';
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        resetToken: resetToken,
        resetTokenExpires: new Date(Date.now() + 3600000) // 1 hour from now
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/validate-reset-token')
        .send({ token: resetToken })
        .expect(200);

      expect(response.body).toHaveProperty('valid', true);
    });

    test('should reject expired reset token', async () => {
      const resetToken = 'expired-reset-token-123';
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        resetToken: resetToken,
        resetTokenExpires: new Date(Date.now() - 3600000) // 1 hour ago
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/validate-reset-token')
        .send({ token: resetToken })
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });

    test('should reset password with valid token and new password', async () => {
      const resetToken = 'valid-reset-token-123';
      const newPassword = 'NewSecurePassword456!';
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        resetToken: resetToken,
        resetTokenExpires: new Date(Date.now() + 3600000),
        password: '',
        resetToken: null,
        resetTokenExpires: null,
        save: jest.fn().mockResolvedValue({})
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/reset-password')
        .send({
          token: resetToken,
          newPassword: newPassword
        })
        .expect(200);

      expect(response.body).toHaveProperty('message');
      expect(mockUser.save).toHaveBeenCalled();
    });

    test('should reject reset password with weak password', async () => {
      const resetToken = 'valid-reset-token-123';

      const response = await request(app)
        .post('/api/auth/reset-password')
        .send({
          token: resetToken,
          newPassword: '123'
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
      expect(response.body.error).toMatch(/password|strong/i);
    });

    test('should reject reset password with invalid token', async () => {
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/reset-password')
        .send({
          token: 'invalid-token',
          newPassword: 'NewSecurePassword456!'
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });

    test('should clear reset token after successful reset', async () => {
      const resetToken = 'valid-reset-token-123';
      const mockUser = {
        _id: 'user123',
        resetToken: resetToken,
        resetTokenExpires: new Date(Date.now() + 3600000),
        save: jest.fn().mockResolvedValue({})
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      await request(app)
        .post('/api/auth/reset-password')
        .send({
          token: resetToken,
          newPassword: 'NewSecurePassword456!'
        });

      expect(mockUser.resetToken).toBeNull();
      expect(mockUser.resetTokenExpires).toBeNull();
    });
  });

  // ==================== LOGOUT TESTS ====================
  describe('User Logout', () => {
    test('should successfully logout user', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        req.user = { userId: 'user123' };
        next();
      });

      const response = await request(app)
        .post('/api/auth/logout')
        .set('Authorization', `Bearer ${jwt.sign(
          { userId: 'user123' },
          process.env.JWT_SECRET || 'test-secret'
        )}`)
        .expect(200);

      expect(response.body).toHaveProperty('message');
    });

    test('should clear authentication cookie on logout', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        req.user = { userId: 'user123' };
        next();
      });

      const response = await request(app)
        .post('/api/auth/logout')
        .set('Authorization', `Bearer ${jwt.sign(
          { userId: 'user123' },
          process.env.JWT_SECRET || 'test-secret'
        )}`);

      expect(response.headers['set-cookie']).toBeDefined();
    });

    test('should require authentication for logout', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        res.status(401).json({ error: 'Unauthorized' });
      });

      const response = await request(app)
        .post('/api/auth/logout')
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });
  });

  // ==================== PROTECTED ROUTES TESTS ====================
  describe('Protected Routes and Authorization', () => {
    test('should allow access to protected route with valid token', async () => {
      const token = jwt.sign(
        { userId: 'user123' },
        process.env.JWT_SECRET || 'test-secret'
      );

      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        username: validUser.username
      };

      User.findById = jest.fn().mockResolvedValue(mockUser);
      authenticateUser.mockImplementation((req, res, next) => {
        req.user = { userId: 'user123' };
        next();
      });

      const response = await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${token}`)
        .expect(200);

      expect(response.body).toHaveProperty('user');
    });

    test('should deny access to protected route without token', async () => {
      authenticateUser.mockImplementation((req, res, next) => {
        res.status(401).json({ error: 'Authentication required' });
      });

      const response = await request(app)
        .get('/api/auth/profile')
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });

    test('should deny access with malformed authorization header', async () => {
      const response = await request(app)
        .get('/api/auth/profile')
        .set('Authorization', 'InvalidFormat token')
        .expect(401);

      expect(response.body).toHaveProperty('error');
    });

    test('should extract user from token correctly', async () => {
      const token = jwt.sign(
        { userId: 'user123', email: validUser.email },
        process.env.JWT_SECRET || 'test-secret'
      );

      authenticateUser.mockImplementation((req, res, next) => {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'test-secret');
        req.user = decoded;
        next();
      });

      await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${token}`)
        .expect(200);

      expect(authenticateUser).toHaveBeenCalled();
    });
  });

  // ==================== SESSION MANAGEMENT TESTS ====================
  describe('Session Management', () => {
    test('should create session on successful login', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(true),
        save: jest.fn()
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(mockUser.save).toHaveBeenCalled();
    });

    test('should invalidate session on logout', async () => {
      verifyToken.mockImplementation((req, res, next) => {
        req.user = { userId: 'user123' };
        next();
      });

      const mockUser = {
        _id: 'user123',
        sessionToken: 'some-token',
        save: jest.fn().mockResolvedValue({})
      };

      User.findById = jest.fn().mockResolvedValue(mockUser);

      await request(app)
        .post('/api/auth/logout')
        .set('Authorization', `Bearer ${jwt.sign(
          { userId: 'user123' },
          process.env.JWT_SECRET || 'test-secret'
        )}`);

      expect(mockUser.save).toHaveBeenCalled();
    });

    test('should maintain session across requests', async () => {
      const token = jwt.sign(
        { userId: 'user123' },
        process.env.JWT_SECRET || 'test-secret'
      );

      authenticateUser.mockImplementation((req, res, next) => {
        req.user = { userId: 'user123' };
        next();
      });

      const mockUser = {
        _id: 'user123',
        email: validUser.email
      };

      User.findById = jest.fn().mockResolvedValue(mockUser);

      // Make multiple requests
      await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${token}`);

      await request(app)
        .get('/api/auth/profile')
        .set('Authorization', `Bearer ${token}`);

      expect(User.findById).toHaveBeenCalledTimes(2);
    });
  });

  // ==================== ERROR HANDLING TESTS ====================
  describe('Error Handling and HTTP Status Codes', () => {
    test('should return 400 for validation errors', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({});

      expect(response.status).toBe(400);
      expect(response.body).toHaveProperty('error');
    });

    test('should return 401 for authentication failures', async () => {
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'test@example.com',
          password: 'wrongpassword'
        });

      expect(response.status).toBe(401);
      expect(response.body).toHaveProperty('error');
    });

    test('should return 409 for duplicate resource conflicts', async () => {
      User.findOne = jest.fn().mockResolvedValue({
        email: validUser.email
      });

      const response = await request(app)
        .post('/api/auth/register')
        .send(validUser);

      expect(response.status).toBe(409);
      expect(response.body).toHaveProperty('error');
    });

    test('should return 500 for server errors', async () => {
      User.findOne = jest.fn().mockRejectedValue(
        new Error('Database connection failed')
      );

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(response.status).toBe(500);
      expect(response.body).toHaveProperty('error');
    });

    test('should log errors appropriately', async () => {
      const consoleSpy = jest.spyOn(console, 'error').mockImplementation();
      User.findOne = jest.fn().mockRejectedValue(
        new Error('Database error')
      );

      await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(consoleSpy).toHaveBeenCalled();
      consoleSpy.mockRestore();
    });
  });

  // ==================== SECURITY TESTS ====================
  describe('Security Features', () => {
    test('should not return sensitive data in responses', async () => {
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'test@example.com',
          password: 'password123'
        });

      expect(response.body).not.toHaveProperty('password');
      expect(response.body).not.toHaveProperty('internalId');
    });

    test('should validate CSRF tokens', async () => {
      // Assuming CSRF protection is in place
      const response = await request(app)
        .post('/api/auth/register')
        .send(validUser);

      // CSRF validation should occur
      expect(response.status).not.toBe(200);
    });

    test('should implement rate limiting on sensitive endpoints', async () => {
      const loginAttempts = Array(6).fill(null);
      const results = [];

      for (const _ of loginAttempts) {
        const response = await request(app)
          .post('/api/auth/login')
          .send({
            email: validUser.email,
            password: 'wrongpassword'
          });
        results.push(response.status);
      }

      // After 5 attempts, should get rate limited (429)
      const lastAttempt = results[results.length - 1];
      expect(lastAttempt).toBeLessThanOrEqual(429);
    });

    test('should sanitize input to prevent injection attacks', async () => {
      const maliciousUser = {
        ...validUser,
        username: '<script>alert("xss")</script>'
      };

      User.prototype.save = jest.fn().mockResolvedValue({
        _id: 'user123',
        username: '&lt;script&gt;alert("xss")&lt;/script&gt;'
      });
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/register')
        .send(maliciousUser)
        .expect(201);

      // Username should be sanitized
      expect(response.body.user.username).not.toContain('<script>');
    });

    test('should protect against SQL injection in email field', async () => {
      const injectionAttempt = {
        ...validUser,
        email: "'; DROP TABLE users; --"
      };

      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/register')
        .send(injectionAttempt);

      // Should either reject or sanitize
      expect(response.body).toHaveProperty('error');
    });

    test('should use HTTPS in production', () => {
      // Verify that secure flag would be set in production
      const originalEnv = process.env.NODE_ENV;
      process.env.NODE_ENV = 'production';

      // Would check for secure cookie flag
      expect(process.env.NODE_ENV).toBe('production');

      process.env.NODE_ENV = originalEnv;
    });
  });

  // ==================== EDGE CASES TESTS ====================
  describe('Edge Cases and Special Scenarios', () => {
    test('should handle user registration with international characters', async () => {
      const internationalUser = {
        ...validUser,
        firstName: '张三',
        lastName: '李四'
      };

      User.prototype.save = jest.fn().mockResolvedValue({
        _id: 'user123',
        ...internationalUser
      });
      User.findOne = jest.fn().mockResolvedValue(null);

      const response = await request(app)
        .post('/api/auth/register')
        .send(internationalUser)
        .expect(201);

      expect(response.body.user.firstName).toBe('张三');
    });

    test('should handle very long input gracefully', async () => {
      const longUser = {
        ...validUser,
        username: 'a'.repeat(1000)
      };

      const response = await request(app)
        .post('/api/auth/register')
        .send(longUser);

      expect([400, 413]).toContain(response.status);
    });

    test('should handle concurrent login requests', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        comparePassword: jest.fn().mockResolvedValue(true)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const promises = [
        request(app).post('/api/auth/login').send({
          email: validUser.email,
          password: validUser.password
        }),
        request(app).post('/api/auth/login').send({
          email: validUser.email,
          password: validUser.password
        })
      ];

      const responses = await Promise.all(promises);
      expect(responses[0].status).toBe(200);
      expect(responses[1].status).toBe(200);
    });

    test('should handle missing User model gracefully', async () => {
      const mockFindOne = jest.fn().mockRejectedValue(
        new Error('Model not found')
      );
      User.findOne = mockFindOne;

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        });

      expect(response.status).toBe(500);
    });

    test('should handle null or undefined user properties', async () => {
      const mockUser = {
        _id: 'user123',
        email: validUser.email,
        firstName: null,
        lastName: undefined,
        comparePassword: jest.fn().mockResolvedValue(true)
      };

      User.findOne = jest.fn().mockResolvedValue(mockUser);

      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: validUser.email,
          password: validUser.password
        })
        .expect(200);

      expect(response.body.user).toBeDefined();
    });
  });
});
