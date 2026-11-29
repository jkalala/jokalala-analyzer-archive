/**
 * Architectural Recommendations for Security Improvements
 *
 * Provides comprehensive architectural patterns and refactoring
 * recommendations for building secure applications.
 */

export interface ArchitecturalRecommendation {
  pattern: string
  title: string
  description: string
  whenToUse: string[]
  benefits: string[]
  implementation: {
    beforeCode: string
    afterCode: string
    explanation: string[]
  }
  relatedPatterns: string[]
  testingStrategy: string
  complianceReferences: string[]
  additionalResources: string[]
}

/**
 * Security Middleware Layer Pattern
 */
export const SECURITY_MIDDLEWARE_PATTERN: ArchitecturalRecommendation = {
  pattern: 'Security Middleware Layer',
  title: 'Implement centralized security middleware for defense in depth',
  description:
    'Create a dedicated security layer that handles authentication, authorization, input validation, rate limiting, and audit logging in a centralized, testable way.',
  whenToUse: [
    'Application has multiple endpoints requiring similar security controls',
    'Security logic is currently duplicated across routes',
    'Need consistent audit logging and monitoring',
    'Want to enforce security policies centrally',
  ],
  benefits: [
    'Single source of truth for security policies',
    'Easier to audit and maintain security controls',
    'Consistent security across all endpoints',
    'Simplified testing of security logic',
    'Separation of concerns: business logic vs security',
  ],
  implementation: {
    beforeCode: `// BEFORE: Security logic scattered across routes
app.post('/api/users', (req, res) => {
  // Authentication check
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'No token' });
  }

  // Authorization check
  const user = verifyToken(token);
  if (!user.roles.includes('admin')) {
    return res.status(403).json({ error: 'Not admin' });
  }

  // Input validation
  if (!req.body.email || !req.body.password) {
    return res.status(400).json({ error: 'Missing fields' });
  }

  // Business logic
  createUser(req.body);
  res.json({ success: true });
});

app.post('/api/products', (req, res) => {
  // Duplicate authentication
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'No token' });
  }

  // Duplicate authorization
  const user = verifyToken(token);
  if (!user.roles.includes('admin')) {
    return res.status(403).json({ error: 'Not admin' });
  }

  // Business logic
  createProduct(req.body);
  res.json({ success: true });
});`,
    afterCode: `// AFTER: Centralized security middleware layer
// middleware/security.ts

import { Request, Response, NextFunction } from 'express';
import { verifyToken } from './auth';
import { rateLimiter } from './rate-limiter';
import { auditLogger } from './audit-logger';

/**
 * Authentication Middleware
 */
export function authenticate(req: Request, res: Response, next: NextFunction) {
  try {
    const token = req.headers.authorization?.split(' ')[1];

    if (!token) {
      auditLogger.logAuthFailure(req, 'No token provided');
      return res.status(401).json({
        error: 'Authentication required',
        code: 'AUTH_REQUIRED'
      });
    }

    const user = verifyToken(token);

    if (!user) {
      auditLogger.logAuthFailure(req, 'Invalid token');
      return res.status(401).json({
        error: 'Invalid token',
        code: 'INVALID_TOKEN'
      });
    }

    // Attach user to request
    req.user = user;

    auditLogger.logAuthSuccess(req, user.id);
    next();

  } catch (error) {
    auditLogger.logAuthError(req, error.message);
    res.status(500).json({
      error: 'Authentication error',
      code: 'AUTH_ERROR'
    });
  }
}

/**
 * Authorization Middleware Factory
 */
export function authorize(requiredRoles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) {
      return res.status(401).json({
        error: 'Authentication required',
        code: 'AUTH_REQUIRED'
      });
    }

    const hasRole = requiredRoles.some(role => req.user.roles.includes(role));

    if (!hasRole) {
      auditLogger.logAuthorizationFailure(req, requiredRoles);
      return res.status(403).json({
        error: 'Insufficient permissions',
        code: 'FORBIDDEN',
        required: requiredRoles
      });
    }

    auditLogger.logAuthorizationSuccess(req, requiredRoles);
    next();
  };
}

/**
 * Input Validation Middleware Factory
 */
export function validateSchema(schema: any) {
  return (req: Request, res: Response, next: NextFunction) => {
    const { error, value } = schema.validate(req.body, {
      abortEarly: false,
      stripUnknown: true
    });

    if (error) {
      auditLogger.logValidationFailure(req, error.details);
      return res.status(400).json({
        error: 'Validation failed',
        code: 'VALIDATION_ERROR',
        details: error.details.map((d: any) => ({
          field: d.path.join('.'),
          message: d.message
        }))
      });
    }

    // Replace req.body with validated/sanitized value
    req.body = value;
    next();
  };
}

/**
 * Security Headers Middleware
 */
export function securityHeaders(req: Request, res: Response, next: NextFunction) {
  // Content Security Policy
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; object-src 'none';"
  );

  // Prevent MIME sniffing
  res.setHeader('X-Content-Type-Options', 'nosniff');

  // Prevent clickjacking
  res.setHeader('X-Frame-Options', 'DENY');

  // XSS Protection
  res.setHeader('X-XSS-Protection', '1; mode=block');

  // Referrer Policy
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  // HTTPS enforcement
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  next();
}

// routes/users.ts
import Joi from 'joi';
import { authenticate, authorize, validateSchema, securityHeaders } from '../middleware/security';
import { rateLimiter } from '../middleware/rate-limiter';

const createUserSchema = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().min(12).required(),
  name: Joi.string().max(100).required()
});

// Clean route handlers with middleware composition
app.post('/api/users',
  securityHeaders,
  rateLimiter({ max: 100, windowMs: 60000 }),
  authenticate,
  authorize(['admin']),
  validateSchema(createUserSchema),
  async (req, res) => {
    try {
      // Business logic only - security handled by middleware
      const user = await createUser(req.body);

      auditLogger.logUserCreated(req.user.id, user.id);

      res.status(201).json({
        success: true,
        user: {
          id: user.id,
          email: user.email,
          name: user.name
        }
      });
    } catch (error) {
      auditLogger.logError(req, error);
      res.status(500).json({
        error: 'User creation failed',
        code: 'CREATE_FAILED'
      });
    }
  }
);

app.post('/api/products',
  securityHeaders,
  rateLimiter({ max: 100, windowMs: 60000 }),
  authenticate,
  authorize(['admin', 'manager']),
  validateSchema(createProductSchema),
  async (req, res) => {
    // Business logic only
    const product = await createProduct(req.body);
    res.status(201).json({ success: true, product });
  }
);`,
    explanation: [
      '1. **Separation of Concerns**: Security logic extracted from business logic',
      '2. **Reusability**: Middleware can be composed for any route',
      '3. **Testability**: Each middleware function can be unit tested independently',
      '4. **Consistency**: Same security checks applied across all protected routes',
      '5. **Maintainability**: Security policy changes in one place',
      '6. **Audit Trail**: Centralized logging of all security events',
      '7. **Type Safety**: TypeScript interfaces ensure correct usage',
    ],
  },
  relatedPatterns: [
    'Chain of Responsibility',
    'Decorator Pattern',
    'Service Layer Pattern',
    'Audit Logging Pattern',
  ],
  testingStrategy: `describe('Security Middleware', () => {
  describe('authenticate', () => {
    it('should reject requests without token', async () => {
      const req = mockRequest({});
      const res = mockResponse();

      await authenticate(req, res, jest.fn());

      expect(res.status).toHaveBeenCalledWith(401);
    });

    it('should attach user to request on valid token', async () => {
      const req = mockRequest({
        headers: { authorization: 'Bearer valid-token' }
      });
      const res = mockResponse();
      const next = jest.fn();

      await authenticate(req, res, next);

      expect(req.user).toBeDefined();
      expect(next).toHaveBeenCalled();
    });
  });

  describe('authorize', () => {
    it('should reject users without required role', async () => {
      const req = mockRequest({ user: { roles: ['user'] } });
      const res = mockResponse();

      await authorize(['admin'])(req, res, jest.fn());

      expect(res.status).toHaveBeenCalledWith(403);
    });

    it('should allow users with required role', async () => {
      const req = mockRequest({ user: { roles: ['admin'] } });
      const res = mockResponse();
      const next = jest.fn();

      await authorize(['admin'])(req, res, next);

      expect(next).toHaveBeenCalled();
    });
  });
});`,
  complianceReferences: [
    'OWASP ASVS: V4 - Access Control',
    'NIST SP 800-53: AC-3 - Access Enforcement',
    'PCI DSS: 6.5 - Security in Development Lifecycle',
  ],
  additionalResources: [
    'https://expressjs.com/en/guide/using-middleware.html',
    'https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html',
    'https://github.com/goldbergyoni/nodebestpractices#6-security-best-practices',
  ],
}

/**
 * Service Layer Pattern for Security
 */
export const SERVICE_LAYER_PATTERN: ArchitecturalRecommendation = {
  pattern: 'Service Layer Pattern',
  title: 'Extract business logic into a service layer with built-in security',
  description:
    'Separate business logic from HTTP handlers into service classes that encapsulate security checks, validation, and business rules.',
  whenToUse: [
    'Business logic is duplicated across multiple routes',
    'Need to reuse logic in different contexts (API, GraphQL, background jobs)',
    'Want to test business logic without HTTP layer',
    'Security checks are mixed with business logic',
  ],
  benefits: [
    'Testable business logic without HTTP mocks',
    'Reusable across different interfaces (REST, GraphQL, CLI)',
    'Security embedded at the business logic level',
    'Easier to reason about complex operations',
    'Clear separation between presentation and business layers',
  ],
  implementation: {
    beforeCode: `// BEFORE: Business logic in route handlers
app.post('/api/transfer', authenticate, async (req, res) => {
  const { from, to, amount } = req.body;

  // Security check
  if (from !== req.user.accountId) {
    return res.status(403).json({ error: 'Not your account' });
  }

  // Business logic mixed with HTTP handling
  const fromAccount = await db.accounts.findOne({ id: from });
  if (fromAccount.balance < amount) {
    return res.status(400).json({ error: 'Insufficient funds' });
  }

  // Transaction logic
  await db.accounts.update({ id: from }, {
    $inc: { balance: -amount }
  });
  await db.accounts.update({ id: to }, {
    $inc: { balance: amount }
  });

  // Audit log
  await db.auditLog.insert({
    type: 'transfer',
    from,
    to,
    amount,
    timestamp: new Date()
  });

  res.json({ success: true });
});`,
    afterCode: `// AFTER: Service layer with embedded security
// services/transfer.service.ts

import { User } from '../types/user';
import { auditLogger } from '../lib/audit-logger';

export class TransferService {
  constructor(
    private accountRepo: AccountRepository,
    private auditLogger: AuditLogger
  ) {}

  /**
   * Transfer money between accounts
   * @throws {UnauthorizedError} if user doesn't own source account
   * @throws {InsufficientFundsError} if insufficient balance
   * @throws {AccountNotFoundError} if account doesn't exist
   */
  async transfer(params: {
    fromAccountId: string;
    toAccountId: string;
    amount: number;
    user: User;
  }): Promise<TransferResult> {
    const { fromAccountId, toAccountId, amount, user } = params;

    // Input validation
    if (amount <= 0) {
      throw new ValidationError('Amount must be positive');
    }

    if (amount > 1000000) {
      throw new ValidationError('Amount exceeds maximum transfer limit');
    }

    // Authorization check
    const fromAccount = await this.accountRepo.findById(fromAccountId);
    if (!fromAccount) {
      throw new AccountNotFoundError(fromAccountId);
    }

    if (fromAccount.userId !== user.id && !user.roles.includes('admin')) {
      this.auditLogger.logUnauthorizedTransferAttempt(user.id, fromAccountId);
      throw new UnauthorizedError('You do not own this account');
    }

    const toAccount = await this.accountRepo.findById(toAccountId);
    if (!toAccount) {
      throw new AccountNotFoundError(toAccountId);
    }

    // Business rule: Check balance
    if (fromAccount.balance < amount) {
      throw new InsufficientFundsError(fromAccount.balance, amount);
    }

    // Business rule: Check daily limit
    const todayTotal = await this.accountRepo.getTotalTransfersToday(fromAccountId);
    if (todayTotal + amount > 10000) {
      throw new DailyLimitExceededError(10000, todayTotal + amount);
    }

    // Execute transfer as atomic transaction
    const result = await this.accountRepo.transaction(async (tx) => {
      await tx.accounts.update(fromAccountId, {
        balance: fromAccount.balance - amount
      });

      await tx.accounts.update(toAccountId, {
        balance: toAccount.balance + amount
      });

      const transfer = await tx.transfers.insert({
        fromAccountId,
        toAccountId,
        amount,
        status: 'completed',
        timestamp: new Date(),
        userId: user.id
      });

      return transfer;
    });

    // Audit logging
    this.auditLogger.logTransfer({
      transferId: result.id,
      userId: user.id,
      fromAccountId,
      toAccountId,
      amount,
      timestamp: result.timestamp
    });

    // Check for suspicious activity
    if (amount > 50000) {
      this.auditLogger.logHighValueTransfer(result.id, amount);
      // Could trigger additional checks or notifications
    }

    return {
      transferId: result.id,
      status: 'completed',
      fromAccount: {
        id: fromAccountId,
        newBalance: fromAccount.balance - amount
      },
      toAccount: {
        id: toAccountId,
        newBalance: toAccount.balance + amount
      }
    };
  }
}

// routes/transfer.routes.ts
import { TransferService } from '../services/transfer.service';

const transferService = new TransferService(accountRepo, auditLogger);

app.post('/api/transfer',
  authenticate,
  validateSchema(transferSchema),
  async (req, res, next) => {
    try {
      const result = await transferService.transfer({
        fromAccountId: req.body.from,
        toAccountId: req.body.to,
        amount: req.body.amount,
        user: req.user
      });

      res.json({
        success: true,
        transfer: result
      });

    } catch (error) {
      // Centralized error handling
      if (error instanceof UnauthorizedError) {
        return res.status(403).json({
          error: error.message,
          code: 'UNAUTHORIZED'
        });
      }

      if (error instanceof InsufficientFundsError) {
        return res.status(400).json({
          error: error.message,
          code: 'INSUFFICIENT_FUNDS',
          available: error.available,
          required: error.required
        });
      }

      if (error instanceof ValidationError) {
        return res.status(400).json({
          error: error.message,
          code: 'VALIDATION_ERROR'
        });
      }

      // Unknown error
      auditLogger.logError(error);
      res.status(500).json({
        error: 'Transfer failed',
        code: 'INTERNAL_ERROR'
      });
    }
  }
);`,
    explanation: [
      '1. **Business Logic Encapsulation**: All transfer logic in one testable class',
      '2. **Security by Default**: Authorization and validation built into service methods',
      '3. **Reusability**: Service can be used from API, GraphQL, background jobs, etc.',
      '4. **Testability**: Easy to unit test without HTTP layer',
      '5. **Transaction Management**: Atomic operations ensure data consistency',
      '6. **Audit Trail**: Built-in logging of all security events',
      '7. **Error Handling**: Custom error types for different failure modes',
    ],
  },
  relatedPatterns: [
    'Repository Pattern',
    'Unit of Work Pattern',
    'Domain-Driven Design',
    'Clean Architecture',
  ],
  testingStrategy: `describe('TransferService', () => {
  let transferService: TransferService;
  let mockAccountRepo: jest.Mocked<AccountRepository>;
  let mockAuditLogger: jest.Mocked<AuditLogger>;

  beforeEach(() => {
    mockAccountRepo = createMockAccountRepo();
    mockAuditLogger = createMockAuditLogger();
    transferService = new TransferService(mockAccountRepo, mockAuditLogger);
  });

  it('should transfer money between accounts', async () => {
    mockAccountRepo.findById
      .mockResolvedValueOnce({ id: '1', userId: 'user1', balance: 1000 })
      .mockResolvedValueOnce({ id: '2', userId: 'user2', balance: 500 });

    const result = await transferService.transfer({
      fromAccountId: '1',
      toAccountId: '2',
      amount: 100,
      user: { id: 'user1', roles: ['user'] }
    });

    expect(result.status).toBe('completed');
    expect(mockAuditLogger.logTransfer).toHaveBeenCalled();
  });

  it('should reject transfer from account user does not own', async () => {
    mockAccountRepo.findById.mockResolvedValueOnce({
      id: '1',
      userId: 'other-user',
      balance: 1000
    });

    await expect(
      transferService.transfer({
        fromAccountId: '1',
        toAccountId: '2',
        amount: 100,
        user: { id: 'user1', roles: ['user'] }
      })
    ).rejects.toThrow(UnauthorizedError);

    expect(mockAuditLogger.logUnauthorizedTransferAttempt).toHaveBeenCalled();
  });

  it('should reject transfer with insufficient funds', async () => {
    mockAccountRepo.findById.mockResolvedValueOnce({
      id: '1',
      userId: 'user1',
      balance: 50
    });

    await expect(
      transferService.transfer({
        fromAccountId: '1',
        toAccountId: '2',
        amount: 100,
        user: { id: 'user1', roles: ['user'] }
      })
    ).rejects.toThrow(InsufficientFundsError);
  });
});`,
  complianceReferences: [
    'OWASP ASVS: V1 - Architecture, Design and Threat Modeling',
    'NIST SP 800-53: SA-8 - Security Engineering Principles',
  ],
  additionalResources: [
    'https://martinfowler.com/eaaCatalog/serviceLayer.html',
    'https://github.com/goldbergyoni/nodebestpractices#1-project-architecture-practices',
    'https://khalilstemmler.com/articles/enterprise-typescript-nodejs/clean-consistent-expressjs-controllers/',
  ],
}

/**
 * Get all architectural recommendations
 */
export function getAllArchitecturalRecommendations(): ArchitecturalRecommendation[] {
  return [SECURITY_MIDDLEWARE_PATTERN, SERVICE_LAYER_PATTERN]
}

/**
 * Get architectural recommendation by pattern name
 */
export function getArchitecturalRecommendation(
  pattern: string
): ArchitecturalRecommendation | null {
  const patterns: Record<string, ArchitecturalRecommendation> = {
    'security-middleware': SECURITY_MIDDLEWARE_PATTERN,
    'service-layer': SERVICE_LAYER_PATTERN,
  }

  return patterns[pattern.toLowerCase()] || null
}

/**
 * Search architectural recommendations by keyword
 */
export function searchArchitecturalRecommendations(
  keyword: string
): ArchitecturalRecommendation[] {
  const lowerKeyword = keyword.toLowerCase()
  return getAllArchitecturalRecommendations().filter(
    (rec) =>
      rec.title.toLowerCase().includes(lowerKeyword) ||
      rec.description.toLowerCase().includes(lowerKeyword) ||
      rec.pattern.toLowerCase().includes(lowerKeyword) ||
      rec.whenToUse.some((use) => use.toLowerCase().includes(lowerKeyword))
  )
}
