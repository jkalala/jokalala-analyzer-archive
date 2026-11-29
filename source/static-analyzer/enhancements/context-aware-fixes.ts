/**
 * Context-Aware Fix Recommendations
 *
 * Provides comprehensive, production-ready fix examples
 * with complete code implementations for each vulnerability type.
 */

export interface FixRecommendation {
  vulnerabilityType: string
  title: string
  description: string
  safeLibraries?: string[]
  vulnerableCode: string
  secureCode: string
  explanation: string[]
  securityPrinciples: string[]
  testCases?: string
  complianceReferences: string[]
  additionalResources: string[]
}

/**
 * Comprehensive fix recommendations for code injection vulnerabilities
 */
export const CODE_INJECTION_FIXES: Record<string, FixRecommendation> = {
  vmExecution: {
    vulnerabilityType: 'VM Execution',
    title: 'Replace vm module with safe alternatives',
    description:
      'The Node.js vm module provides insufficient sandboxing and can be escaped. Use vm2 for proper isolation.',
    safeLibraries: ['vm2', 'isolated-vm'],
    vulnerableCode: `// VULNERABLE CODE:
app.post('/execute-script', (req, res) => {
  const vm = require('vm');
  const userScript = req.body.script;

  // VULNERABLE: vm.runInNewContext can be escaped
  const result = vm.runInNewContext(userScript, {});
  res.json({ result });
});`,
    secureCode: `// SECURE IMPLEMENTATION:
const { VM } = require('vm2'); // npm install vm2
const Joi = require('joi'); // npm install joi

// Input validation schema
const scriptSchema = Joi.object({
  script: Joi.string().max(1000).required()
});

app.post('/execute-script',
  authenticate, // Require authentication
  authorize(['admin']), // Require admin role
  async (req, res) => {
    try {
      // 1. Validate input
      const { error, value } = scriptSchema.validate(req.body);
      if (error) {
        return res.status(400).json({
          error: 'Invalid input',
          details: error.details
        });
      }

      const { script } = value;

      // 2. Block dangerous patterns
      const dangerousPatterns = [
        /require\\(/,
        /process\\./,
        /fs\\./,
        /child_process/,
        /eval\\(/,
        /Function\\(/,
        /__dirname/,
        /__filename/
      ];

      for (const pattern of dangerousPatterns) {
        if (pattern.test(script)) {
          // Log security violation
          console.warn(\`Blocked dangerous script from user \${req.user.id}\`);
          return res.status(400).json({
            error: 'Script contains prohibited operations'
          });
        }
      }

      // 3. Execute in safe sandbox using vm2
      const sandbox = new VM({
        timeout: 1000, // 1 second timeout
        sandbox: {
          // Provide limited safe APIs
          console: {
            log: (...args) => console.log('[Sandbox]', ...args)
          },
          Math: Math,
          Date: Date,
          JSON: JSON
        },
        // Disable access to Node.js internals
        require: {
          builtin: [], // No built-in modules
          external: false, // No external modules
          root: './' // Restrict file access
        }
      });

      const result = sandbox.run(script);

      // 4. Audit log
      console.info(\`Script executed by user \${req.user.id}\`);

      res.json({ result });

    } catch (error) {
      console.error('Script execution error:', error.message);
      res.status(400).json({
        error: 'Script execution failed',
        message: error.message
      });
    }
  }
);`,
    explanation: [
      '1. **Authentication & Authorization**: Only authenticated admin users can execute scripts',
      '2. **Input Validation**: Use Joi to validate script length and format',
      '3. **Pattern Blocking**: Reject scripts containing dangerous operations',
      '4. **Safe Sandboxing**: Use vm2 library with strict timeout and limited APIs',
      '5. **Audit Logging**: Log all script execution attempts for security monitoring',
      '6. **Error Handling**: Never expose stack traces to users',
    ],
    securityPrinciples: [
      'Principle of Least Privilege: Limit sandbox capabilities to minimum required',
      'Defense in Depth: Multiple validation layers (auth, input, pattern, sandbox)',
      'Fail Secure: Default deny for dangerous patterns',
      'Audit & Monitor: Log all security-sensitive operations',
    ],
    testCases: `describe('Script Execution Security', () => {
  test('should block process access', async () => {
    const response = await request(app)
      .post('/execute-script')
      .set('Authorization', 'Bearer admin-token')
      .send({ script: 'return process.env' });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('prohibited');
  });

  test('should enforce timeout', async () => {
    const response = await request(app)
      .post('/execute-script')
      .set('Authorization', 'Bearer admin-token')
      .send({ script: 'while(true){}' });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('timeout');
  });

  test('should require authentication', async () => {
    const response = await request(app)
      .post('/execute-script')
      .send({ script: '1+1' });

    expect(response.status).toBe(401);
  });
});`,
    complianceReferences: [
      'OWASP A03:2021 - Injection',
      'CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code',
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'PCI DSS: 6.5.1 - Injection Flaws',
    ],
    additionalResources: [
      'https://github.com/patriksimek/vm2',
      'https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html',
      'https://cwe.mitre.org/data/definitions/95.html',
    ],
  },

  bufferDeserialization: {
    vulnerabilityType: 'Buffer Deserialization',
    title: 'Secure buffer deserialization with validation',
    description:
      'Never deserialize untrusted data without validation. Use schema validation and size limits.',
    safeLibraries: ['joi', 'ajv', 'yup', 'zod'],
    vulnerableCode: `// VULNERABLE CODE:
app.post('/load-buffer', (req, res) => {
  const { deserialize } = require('v8');
  const bufferData = req.body.data;

  // VULNERABLE: No validation, arbitrary data deserialization
  const buffer = Buffer.from(bufferData);
  const deserialized = deserialize(buffer);

  res.json(deserialized);
});`,
    secureCode: `// SECURE IMPLEMENTATION:
const Joi = require('joi');

// Define strict data schema
const dataSchema = Joi.object({
  id: Joi.string().uuid().required(),
  name: Joi.string().max(100).required(),
  value: Joi.number().min(0).max(1000000).optional(),
  metadata: Joi.object({
    createdAt: Joi.date().iso().required(),
    tags: Joi.array().items(Joi.string().max(50)).max(10)
  }).optional()
});

app.post('/load-data',
  authenticate,
  rateLimiter({ max: 100, windowMs: 60000 }), // Rate limiting
  async (req, res) => {
    try {
      const bufferData = req.body.data;

      // 1. Validate input size
      const MAX_SIZE = 1024 * 1024; // 1MB limit
      if (Buffer.byteLength(bufferData) > MAX_SIZE) {
        return res.status(413).json({
          error: 'Payload too large',
          maxSize: MAX_SIZE
        });
      }

      // 2. Convert to string and parse as JSON (NOT v8.deserialize)
      let jsonString;
      try {
        jsonString = Buffer.from(bufferData, 'base64').toString('utf8');
      } catch (error) {
        return res.status(400).json({
          error: 'Invalid encoding'
        });
      }

      // 3. Parse JSON safely
      let parsedData;
      try {
        parsedData = JSON.parse(jsonString);
      } catch (error) {
        return res.status(400).json({
          error: 'Invalid JSON format'
        });
      }

      // 4. Validate against schema
      const { error, value } = dataSchema.validate(parsedData, {
        stripUnknown: true // Remove unknown fields
      });

      if (error) {
        return res.status(400).json({
          error: 'Data validation failed',
          details: error.details
        });
      }

      // 5. Additional security checks
      const dangerousKeys = ['__proto__', 'constructor', 'prototype'];
      const hasDangerousKeys = (obj: any): boolean => {
        if (typeof obj !== 'object' || obj === null) return false;

        for (const key of Object.keys(obj)) {
          if (dangerousKeys.includes(key)) return true;
          if (typeof obj[key] === 'object') {
            if (hasDangerousKeys(obj[key])) return true;
          }
        }
        return false;
      };

      if (hasDangerousKeys(value)) {
        console.warn(\`Prototype pollution attempt from user \${req.user.id}\`);
        return res.status(400).json({
          error: 'Malicious payload detected'
        });
      }

      // 6. Process validated data
      console.info(\`Data loaded by user \${req.user.id}\`);
      res.json({
        success: true,
        data: value
      });

    } catch (error) {
      console.error('Data loading error:', error.message);
      res.status(500).json({
        error: 'Processing failed'
      });
    }
  }
);`,
    explanation: [
      '1. **Never use v8.deserialize()**: Use JSON.parse() instead for user data',
      '2. **Size Limits**: Enforce maximum payload size to prevent DoS',
      '3. **Schema Validation**: Validate structure and types with Joi/Zod',
      '4. **Strip Unknown Fields**: Remove unexpected properties',
      '5. **Prototype Pollution Protection**: Check for __proto__, constructor, prototype',
      '6. **Rate Limiting**: Prevent abuse with request limits',
    ],
    securityPrinciples: [
      'Never Trust User Input: Validate everything',
      'Fail Secure: Reject unknown or malformed data',
      'Defense in Depth: Size limits + schema validation + pollution checks',
      'Least Privilege: Only accept required fields',
    ],
    testCases: `describe('Data Deserialization Security', () => {
  test('should reject oversized payloads', async () => {
    const largeData = Buffer.alloc(2 * 1024 * 1024).toString('base64');
    const response = await request(app)
      .post('/load-data')
      .set('Authorization', 'Bearer token')
      .send({ data: largeData });

    expect(response.status).toBe(413);
  });

  test('should block prototype pollution', async () => {
    const malicious = { __proto__: { polluted: true } };
    const data = Buffer.from(JSON.stringify(malicious)).toString('base64');

    const response = await request(app)
      .post('/load-data')
      .set('Authorization', 'Bearer token')
      .send({ data });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('Malicious');
  });

  test('should validate data structure', async () => {
    const invalid = { invalid: 'field' };
    const data = Buffer.from(JSON.stringify(invalid)).toString('base64');

    const response = await request(app)
      .post('/load-data')
      .set('Authorization', 'Bearer token')
      .send({ data });

    expect(response.status).toBe(400);
  });
});`,
    complianceReferences: [
      'OWASP A08:2021 - Software and Data Integrity Failures',
      'CWE-502: Deserialization of Untrusted Data',
      'CWE-1321: Improperly Controlled Modification of Object Prototype Attributes',
      'NIST SP 800-53: SI-10 - Information Input Validation',
    ],
    additionalResources: [
      'https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html',
      'https://portswigger.net/web-security/deserialization',
      'https://github.com/hapijs/joi',
    ],
  },

  functionConstructor: {
    vulnerabilityType: 'Function Constructor',
    title: 'Replace Function constructor with safe function mapping',
    description:
      'Dynamic function creation from user input is extremely dangerous. Use predefined function maps instead.',
    safeLibraries: ['mathjs', 'expr-eval'],
    vulnerableCode: `// VULNERABLE CODE:
app.post('/create-function', (req, res) => {
  const functionBody = req.body.functionBody;

  // VULNERABLE: Arbitrary code execution
  const dynamicFunction = new Function('return ' + functionBody)();
  const result = dynamicFunction();

  res.json({ result });
});`,
    secureCode: `// SECURE IMPLEMENTATION:
const math = require('mathjs'); // npm install mathjs

// Define allowed operations explicitly
const allowedOperations = {
  add: (a, b) => a + b,
  subtract: (a, b) => a - b,
  multiply: (a, b) => a * b,
  divide: (a, b) => {
    if (b === 0) throw new Error('Division by zero');
    return a / b;
  },
  power: (a, b) => Math.pow(a, b),
  sqrt: (a) => {
    if (a < 0) throw new Error('Cannot calculate square root of negative number');
    return Math.sqrt(a);
  }
};

// Input validation schema
const calculationSchema = Joi.object({
  operation: Joi.string().valid(...Object.keys(allowedOperations)).required(),
  operands: Joi.array().items(Joi.number()).min(1).max(10).required()
});

app.post('/calculate',
  authenticate,
  async (req, res) => {
    try {
      // 1. Validate input
      const { error, value } = calculationSchema.validate(req.body);
      if (error) {
        return res.status(400).json({
          error: 'Invalid input',
          details: error.details
        });
      }

      const { operation, operands } = value;

      // 2. Execute safe predefined function
      const func = allowedOperations[operation];
      const result = func(...operands);

      // 3. Validate result
      if (!Number.isFinite(result)) {
        return res.status(400).json({
          error: 'Invalid calculation result'
        });
      }

      res.json({
        operation,
        operands,
        result
      });

    } catch (error) {
      res.status(400).json({
        error: error.message
      });
    }
  }
);

// Alternative: Use math.js for safe expression evaluation
app.post('/evaluate-expression',
  authenticate,
  async (req, res) => {
    try {
      const { expression } = req.body;

      // 1. Validate expression length
      if (!expression || expression.length > 100) {
        return res.status(400).json({
          error: 'Invalid expression'
        });
      }

      // 2. Use math.js for safe evaluation (no arbitrary code execution)
      const result = math.evaluate(expression);

      res.json({
        expression,
        result
      });

    } catch (error) {
      res.status(400).json({
        error: 'Evaluation failed',
        message: error.message
      });
    }
  }
);`,
    explanation: [
      '1. **Never Use Function Constructor**: Always use predefined functions',
      '2. **Whitelist Allowed Operations**: Only permit specific safe operations',
      '3. **Input Validation**: Validate operation names and operands',
      '4. **Safe Libraries**: Use math.js for expression evaluation if needed',
      '5. **Result Validation**: Check outputs are valid numbers',
    ],
    securityPrinciples: [
      'Whitelist Over Blacklist: Define allowed operations explicitly',
      'Principle of Least Privilege: Only provide necessary functionality',
      'Fail Secure: Reject unknown operations',
    ],
    testCases: `describe('Function Execution Security', () => {
  test('should only allow whitelisted operations', async () => {
    const response = await request(app)
      .post('/calculate')
      .set('Authorization', 'Bearer token')
      .send({ operation: 'eval', operands: [1, 2] });

    expect(response.status).toBe(400);
  });

  test('should validate operands', async () => {
    const response = await request(app)
      .post('/calculate')
      .set('Authorization', 'Bearer token')
      .send({ operation: 'add', operands: ['not', 'numbers'] });

    expect(response.status).toBe(400);
  });

  test('should handle division by zero', async () => {
    const response = await request(app)
      .post('/calculate')
      .set('Authorization', 'Bearer token')
      .send({ operation: 'divide', operands: [10, 0] });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('zero');
  });
});`,
    complianceReferences: [
      'OWASP A03:2021 - Injection',
      'CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code',
      'CWE-470: Use of Externally-Controlled Input to Select Classes or Code',
    ],
    additionalResources: [
      'https://mathjs.org/',
      'https://github.com/silentmatt/expr-eval',
      'https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html',
    ],
  },
}

/**
 * Comprehensive fix recommendations for SQL injection vulnerabilities
 */
export const SQL_INJECTION_FIXES: Record<string, FixRecommendation> = {
  parameterizedQueries: {
    vulnerabilityType: 'SQL Injection',
    title: 'Use parameterized queries to prevent SQL injection',
    description:
      'Never concatenate user input into SQL queries. Always use parameterized queries or prepared statements.',
    safeLibraries: ['pg', 'mysql2', 'sqlite3', 'sequelize', 'typeorm', 'knex'],
    vulnerableCode: `// VULNERABLE CODE:
const express = require('express');
const mysql = require('mysql');

app.get('/user/:id', (req, res) => {
  const userId = req.params.id;

  // VULNERABLE: String concatenation allows SQL injection
  const query = "SELECT * FROM users WHERE id = '" + userId + "'";

  connection.query(query, (error, results) => {
    if (error) throw error;
    res.json(results);
  });
});

// Attack example: /user/1' OR '1'='1`,
    secureCode: `// SECURE IMPLEMENTATION:
const express = require('express');
const mysql = require('mysql2/promise'); // Use promise-based API
const Joi = require('joi');

// Input validation schema
const userIdSchema = Joi.object({
  id: Joi.string().uuid().required() // Expect UUID format
});

app.get('/user/:id',
  authenticate,
  async (req, res) => {
    try {
      // 1. Validate input
      const { error, value } = userIdSchema.validate(req.params);
      if (error) {
        return res.status(400).json({
          error: 'Invalid user ID format',
          details: error.details
        });
      }

      const { id } = value;

      // 2. Use parameterized query (NEVER concatenate)
      const query = 'SELECT id, username, email, created_at FROM users WHERE id = ?';
      const [rows] = await connection.execute(query, [id]);

      // 3. Check authorization
      if (rows.length === 0) {
        return res.status(404).json({ error: 'User not found' });
      }

      const user = rows[0];
      if (user.id !== req.user.id && !req.user.roles.includes('admin')) {
        return res.status(403).json({ error: 'Access denied' });
      }

      // 4. Sanitize output (remove sensitive fields)
      const { password_hash, reset_token, ...safeUser } = user;

      res.json(safeUser);

    } catch (error) {
      console.error('Database error:', error.message);
      // Don't expose database errors to users
      res.status(500).json({
        error: 'Internal server error'
      });
    }
  }
);

// Example with complex queries using Knex.js
const knex = require('knex')({
  client: 'mysql2',
  connection: { /* config */ }
});

app.get('/search-users',
  authenticate,
  authorize(['admin']),
  async (req, res) => {
    try {
      const { username, email, role } = req.query;

      // Build query safely with query builder
      let query = knex('users')
        .select('id', 'username', 'email', 'role', 'created_at');

      // Add filters conditionally
      if (username) {
        query = query.where('username', 'like', \`%\${knex.raw('??', [username])}%\`);
      }
      if (email) {
        query = query.where('email', 'like', \`%\${knex.raw('??', [email])}%\`);
      }
      if (role) {
        query = query.where('role', role);
      }

      // Add pagination
      const page = parseInt(req.query.page) || 1;
      const limit = Math.min(parseInt(req.query.limit) || 20, 100);
      query = query.limit(limit).offset((page - 1) * limit);

      const users = await query;

      res.json({
        users,
        page,
        limit,
        total: users.length
      });

    } catch (error) {
      console.error('Search error:', error.message);
      res.status(500).json({ error: 'Search failed' });
    }
  }
);`,
    explanation: [
      '1. **Always Use Parameterized Queries**: Use ? placeholders or named parameters',
      '2. **Input Validation**: Validate format, type, and length before using in queries',
      '3. **Use Query Builders**: Libraries like Knex.js prevent concatenation errors',
      '4. **Least Privilege**: Database user should have minimal permissions',
      '5. **Never Expose DB Errors**: Generic error messages to users, detailed logs for admins',
      '6. **Output Sanitization**: Remove sensitive fields before sending to client',
    ],
    securityPrinciples: [
      'Defense in Depth: Validation + Parameterization + Authorization + Error Handling',
      'Principle of Least Privilege: Limit database user permissions',
      'Fail Secure: Reject invalid inputs, generic error messages',
      'Separation of Concerns: Use ORM/query builder to abstract SQL',
    ],
    testCases: `describe('SQL Injection Protection', () => {
  test('should block SQL injection in user ID', async () => {
    const maliciousId = "1' OR '1'='1";
    const response = await request(app)
      .get(\`/user/\${maliciousId}\`)
      .set('Authorization', 'Bearer token');

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('Invalid');
  });

  test('should use parameterized queries', async () => {
    const spy = jest.spyOn(connection, 'execute');

    await request(app)
      .get('/user/123e4567-e89b-12d3-a456-426614174000')
      .set('Authorization', 'Bearer token');

    expect(spy).toHaveBeenCalledWith(
      expect.stringContaining('?'),
      expect.arrayContaining([expect.any(String)])
    );
  });

  test('should enforce authorization', async () => {
    const response = await request(app)
      .get('/user/other-user-id')
      .set('Authorization', 'Bearer non-admin-token');

    expect(response.status).toBe(403);
  });
});`,
    complianceReferences: [
      'OWASP A03:2021 - Injection',
      'CWE-89: SQL Injection',
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'PCI DSS: 6.5.1 - Injection Flaws',
    ],
    additionalResources: [
      'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
      'https://knexjs.org/',
      'https://node-postgres.com/features/queries#parameterized-query',
    ],
  },
}

/**
 * Comprehensive fix recommendations for XSS vulnerabilities
 */
export const XSS_FIXES: Record<string, FixRecommendation> = {
  outputEncoding: {
    vulnerabilityType: 'Cross-Site Scripting (XSS)',
    title: 'Sanitize and encode user input before rendering',
    description:
      'Never render untrusted data without proper sanitization and encoding. Use DOMPurify for HTML and context-specific encoding.',
    safeLibraries: ['dompurify', 'he', 'validator', 'xss'],
    vulnerableCode: `// VULNERABLE CODE (React):
function UserProfile({ user }) {
  // VULNERABLE: Directly rendering user input
  return (
    <div>
      <h1>{user.name}</h1>
      <div dangerouslySetInnerHTML={{ __html: user.bio }} />
    </div>
  );
}

// VULNERABLE CODE (Express + EJS):
app.get('/profile/:id', (req, res) => {
  const user = getUserById(req.params.id);
  // VULNERABLE: Rendering unescaped HTML
  res.render('profile', {
    name: user.name,
    bio: user.bio
  });
});

// Attack example: bio = "<script>alert(document.cookie)</script>"`,
    secureCode: `// SECURE IMPLEMENTATION (React):
import DOMPurify from 'dompurify';
import { useEffect, useState } from 'react';

function UserProfile({ user }) {
  const [sanitizedBio, setSanitizedBio] = useState('');

  useEffect(() => {
    // 1. Sanitize HTML before rendering
    const clean = DOMPurify.sanitize(user.bio, {
      ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'p', 'br', 'ul', 'ol', 'li'],
      ALLOWED_ATTR: ['class'],
      KEEP_CONTENT: true,
      // Remove all event handlers
      FORBID_ATTR: ['onerror', 'onclick', 'onload'],
      // Prevent javascript: protocol
      FORBID_TAGS: ['script', 'iframe', 'object', 'embed'],
    });
    setSanitizedBio(clean);
  }, [user.bio]);

  return (
    <div>
      {/* 2. Use text content by default (auto-escaped) */}
      <h1>{user.name}</h1>

      {/* 3. Only use dangerouslySetInnerHTML with sanitized content */}
      <div
        className="user-bio"
        dangerouslySetInnerHTML={{ __html: sanitizedBio }}
      />
    </div>
  );
}

// SECURE IMPLEMENTATION (Express + DOMPurify):
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

app.get('/profile/:id',
  authenticate,
  async (req, res) => {
    try {
      const user = await getUserById(req.params.id);

      // 1. Sanitize HTML content
      const sanitizedBio = DOMPurify.sanitize(user.bio, {
        ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'p', 'br'],
        ALLOWED_ATTR: [],
      });

      // 2. Set CSP headers
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; object-src 'none';"
      );

      // 3. Render with sanitized content
      res.render('profile', {
        name: user.name, // EJS auto-escapes by default
        bio: sanitizedBio,
        // Use <%- bio %> in template for raw HTML (already sanitized)
        // Use <%= name %> in template for auto-escaped text
      });

    } catch (error) {
      res.status(500).json({ error: 'Profile loading failed' });
    }
  }
);

// SECURE URL encoding for href attributes:
const validator = require('validator');

function SafeLink({ url, text }) {
  // Validate URL before rendering
  const isValidUrl = validator.isURL(url, {
    protocols: ['http', 'https'],
    require_protocol: true,
  });

  if (!isValidUrl) {
    return <span>{text}</span>;
  }

  // Block javascript: protocol
  if (url.toLowerCase().startsWith('javascript:')) {
    return <span>{text}</span>;
  }

  return <a href={url} rel="noopener noreferrer">{text}</a>;
}`,
    explanation: [
      '1. **Use DOMPurify**: Sanitize all HTML content before rendering',
      '2. **Whitelist Allowed Tags**: Only permit safe HTML tags and attributes',
      '3. **Auto-Escape by Default**: Use text content, not HTML, when possible',
      '4. **CSP Headers**: Set Content-Security-Policy to block inline scripts',
      '5. **Validate URLs**: Check URL format and block javascript: protocol',
      '6. **Context-Specific Encoding**: HTML encode for HTML, URL encode for URLs',
    ],
    securityPrinciples: [
      'Defense in Depth: Sanitization + CSP + URL Validation',
      'Whitelist Over Blacklist: Define allowed tags explicitly',
      'Fail Secure: Render as text if validation fails',
      'Least Privilege: Minimal HTML tags and attributes',
    ],
    testCases: `describe('XSS Protection', () => {
  test('should sanitize script tags', () => {
    const malicious = '<script>alert("XSS")</script>';
    const sanitized = DOMPurify.sanitize(malicious);

    expect(sanitized).not.toContain('<script');
    expect(sanitized).toBe('');
  });

  test('should remove event handlers', () => {
    const malicious = '<img src=x onerror="alert(1)">';
    const sanitized = DOMPurify.sanitize(malicious);

    expect(sanitized).not.toContain('onerror');
  });

  test('should block javascript protocol', () => {
    const malicious = '<a href="javascript:alert(1)">Click</a>';
    const sanitized = DOMPurify.sanitize(malicious, {
      ALLOWED_TAGS: ['a'],
      ALLOWED_ATTR: ['href'],
    });

    expect(sanitized).not.toContain('javascript:');
  });

  test('should allow safe HTML', () => {
    const safe = '<p>Hello <strong>world</strong>!</p>';
    const sanitized = DOMPurify.sanitize(safe, {
      ALLOWED_TAGS: ['p', 'strong'],
    });

    expect(sanitized).toBe(safe);
  });
});`,
    complianceReferences: [
      'OWASP A03:2021 - Injection',
      'CWE-79: Cross-site Scripting (XSS)',
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'PCI DSS: 6.5.7 - Cross-site Scripting',
    ],
    additionalResources: [
      'https://github.com/cure53/DOMPurify',
      'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
      'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
    ],
  },
}

/**
 * Comprehensive fix recommendations for command injection vulnerabilities
 */
export const COMMAND_INJECTION_FIXES: Record<string, FixRecommendation> = {
  safeExecution: {
    vulnerabilityType: 'Command Injection',
    title: 'Use safe alternatives to exec() and shell execution',
    description:
      'Never pass user input to exec(), execSync(), or spawn() with shell: true. Use execFile() or spawn() without shell.',
    safeLibraries: ['execa', 'child_process.execFile'],
    vulnerableCode: `// VULNERABLE CODE:
const { exec } = require('child_process');

app.post('/convert-image', (req, res) => {
  const filename = req.body.filename;

  // VULNERABLE: Command injection via filename
  const command = \`convert \${filename} output.png\`;

  exec(command, (error, stdout, stderr) => {
    if (error) {
      res.status(500).send('Conversion failed');
    } else {
      res.send('Converted successfully');
    }
  });
});

// Attack example: filename = "input.jpg; rm -rf /"`,
    secureCode: `// SECURE IMPLEMENTATION:
const { execFile } = require('child_process');
const path = require('path');
const Joi = require('joi');
const sanitize = require('sanitize-filename');

// Input validation schema
const imageConversionSchema = Joi.object({
  filename: Joi.string()
    .pattern(/^[a-zA-Z0-9_-]+\\.(jpg|jpeg|png|gif)$/)
    .max(100)
    .required()
});

app.post('/convert-image',
  authenticate,
  rateLimiter({ max: 10, windowMs: 60000 }),
  async (req, res) => {
    try {
      // 1. Validate input
      const { error, value } = imageConversionSchema.validate(req.body);
      if (error) {
        return res.status(400).json({
          error: 'Invalid filename format',
          details: error.details
        });
      }

      let { filename } = value;

      // 2. Additional filename sanitization
      filename = sanitize(filename);

      // 3. Construct safe file paths
      const uploadsDir = path.resolve(__dirname, './uploads');
      const inputPath = path.resolve(uploadsDir, filename);
      const outputPath = path.resolve(uploadsDir, \`converted_\${Date.now()}.png\`);

      // 4. Verify file is within allowed directory
      if (!inputPath.startsWith(uploadsDir)) {
        return res.status(400).json({
          error: 'Invalid file path'
        });
      }

      // 5. Check file exists and is readable
      const fs = require('fs').promises;
      try {
        await fs.access(inputPath, fs.constants.R_OK);
      } catch {
        return res.status(404).json({
          error: 'File not found'
        });
      }

      // 6. Use execFile with argument array (NO SHELL)
      const { promisify } = require('util');
      const execFileAsync = promisify(execFile);

      await execFileAsync('convert', [
        inputPath,
        '-resize', '800x600',
        '-quality', '85',
        outputPath
      ], {
        timeout: 10000, // 10 second timeout
        maxBuffer: 10 * 1024 * 1024, // 10MB buffer
        // CRITICAL: Do NOT set shell: true
      });

      console.info(\`Image converted by user \${req.user.id}: \${filename}\`);

      res.json({
        success: true,
        outputFile: path.basename(outputPath)
      });

    } catch (error) {
      console.error('Conversion error:', error.message);

      if (error.code === 'ETIMEDOUT') {
        return res.status(408).json({
          error: 'Conversion timed out'
        });
      }

      res.status(500).json({
        error: 'Conversion failed'
      });
    }
  }
);

// Alternative: Use execa library for better API
const execa = require('execa');

app.post('/process-video',
  authenticate,
  async (req, res) => {
    try {
      const { filename } = req.body;

      // Validate and sanitize filename (same as above)
      // ...

      // Use execa (automatically prevents shell injection)
      const { stdout, stderr } = await execa('ffmpeg', [
        '-i', inputPath,
        '-c:v', 'libx264',
        '-crf', '23',
        outputPath
      ], {
        timeout: 30000,
        reject: true, // Throw on non-zero exit
      });

      res.json({ success: true });

    } catch (error) {
      console.error('Video processing error:', error.message);
      res.status(500).json({ error: 'Processing failed' });
    }
  }
);`,
    explanation: [
      '1. **Never Use exec() or shell: true**: Use execFile() or spawn() instead',
      '2. **Argument Arrays**: Pass arguments as array, not concatenated string',
      '3. **Input Validation**: Whitelist allowed characters and file extensions',
      '4. **Filename Sanitization**: Use sanitize-filename library',
      '5. **Path Validation**: Verify files are within allowed directories',
      '6. **Timeouts**: Set execution timeouts to prevent DoS',
    ],
    securityPrinciples: [
      'Defense in Depth: Validation + Sanitization + Safe APIs + Path Checks',
      'Principle of Least Privilege: Minimal command permissions',
      'Fail Secure: Reject invalid inputs, never construct shell commands',
      'Input Validation: Whitelist allowed characters and extensions',
    ],
    testCases: `describe('Command Injection Protection', () => {
  test('should block shell metacharacters', async () => {
    const malicious = 'input.jpg; rm -rf /';
    const response = await request(app)
      .post('/convert-image')
      .set('Authorization', 'Bearer token')
      .send({ filename: malicious });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('Invalid');
  });

  test('should use execFile with argument array', async () => {
    const spy = jest.spyOn(require('child_process'), 'execFile');

    await request(app)
      .post('/convert-image')
      .set('Authorization', 'Bearer token')
      .send({ filename: 'test.jpg' });

    expect(spy).toHaveBeenCalledWith(
      'convert',
      expect.arrayContaining([expect.any(String)]),
      expect.objectContaining({ timeout: expect.any(Number) }),
      expect.any(Function)
    );
  });

  test('should enforce timeout', async () => {
    jest.setTimeout(15000);

    const response = await request(app)
      .post('/convert-image')
      .set('Authorization', 'Bearer token')
      .send({ filename: 'large-file.jpg' });

    // Should timeout after 10 seconds
    expect(response.status).toBe(408);
  });
});`,
    complianceReferences: [
      'OWASP A03:2021 - Injection',
      'CWE-78: OS Command Injection',
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'PCI DSS: 6.5.1 - Injection Flaws',
    ],
    additionalResources: [
      'https://github.com/sindresorhus/execa',
      'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html',
      'https://nodejs.org/api/child_process.html#child_process_child_process_execfile_file_args_options_callback',
    ],
  },
}

/**
 * Comprehensive fix recommendations for path traversal vulnerabilities
 */
export const PATH_TRAVERSAL_FIXES: Record<string, FixRecommendation> = {
  pathValidation: {
    vulnerabilityType: 'Path Traversal',
    title: 'Validate and sanitize file paths to prevent directory traversal',
    description:
      'Never directly use user input in file paths. Always validate, normalize, and restrict to allowed directories.',
    safeLibraries: ['path', 'sanitize-filename'],
    vulnerableCode: `// VULNERABLE CODE:
const fs = require('fs');
const path = require('path');

app.get('/download/:filename', (req, res) => {
  const filename = req.params.filename;

  // VULNERABLE: Directory traversal via filename
  const filePath = path.join(__dirname, 'uploads', filename);

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.status(404).send('File not found');
    } else {
      res.send(data);
    }
  });
});

// Attack example: /download/../../etc/passwd`,
    secureCode: `// SECURE IMPLEMENTATION:
const fs = require('fs').promises;
const path = require('path');
const sanitize = require('sanitize-filename');
const Joi = require('joi');

// Input validation schema
const filenameSchema = Joi.object({
  filename: Joi.string()
    .pattern(/^[a-zA-Z0-9_-]+\\.[a-zA-Z0-9]+$/)
    .max(255)
    .required()
});

app.get('/download/:filename',
  authenticate,
  rateLimiter({ max: 50, windowMs: 60000 }),
  async (req, res) => {
    try {
      // 1. Validate input format
      const { error, value } = filenameSchema.validate(req.params);
      if (error) {
        return res.status(400).json({
          error: 'Invalid filename format',
          details: error.details
        });
      }

      let { filename } = value;

      // 2. Sanitize filename (removes path traversal sequences)
      filename = sanitize(filename);

      // 3. Define allowed directory
      const uploadsDir = path.resolve(__dirname, 'uploads');

      // 4. Resolve absolute path
      const requestedPath = path.resolve(uploadsDir, filename);

      // 5. CRITICAL: Verify path is within allowed directory
      if (!requestedPath.startsWith(uploadsDir + path.sep)) {
        console.warn(\`Path traversal attempt by user \${req.user.id}: \${filename}\`);
        return res.status(400).json({
          error: 'Invalid file path'
        });
      }

      // 6. Check file exists and is a file (not directory)
      const stats = await fs.stat(requestedPath);
      if (!stats.isFile()) {
        return res.status(400).json({
          error: 'Invalid file'
        });
      }

      // 7. Check user authorization for this file
      const fileOwner = await getFileOwner(requestedPath);
      if (fileOwner !== req.user.id && !req.user.roles.includes('admin')) {
        return res.status(403).json({
          error: 'Access denied'
        });
      }

      // 8. Read and send file securely
      const data = await fs.readFile(requestedPath);

      // Set secure headers
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', \`attachment; filename="\${sanitize(filename)}"\`);
      res.setHeader('X-Content-Type-Options', 'nosniff');

      res.send(data);

      console.info(\`File downloaded by user \${req.user.id}: \${filename}\`);

    } catch (error) {
      if (error.code === 'ENOENT') {
        return res.status(404).json({ error: 'File not found' });
      }

      console.error('File download error:', error.message);
      res.status(500).json({ error: 'Download failed' });
    }
  }
);

// Alternative: Whitelist allowed files
const ALLOWED_FILES = new Set([
  'report.pdf',
  'invoice.pdf',
  'receipt.pdf',
  // ... predefined list
]);

app.get('/download-allowed/:filename',
  authenticate,
  async (req, res) => {
    const { filename } = req.params;

    // Only allow whitelisted files
    if (!ALLOWED_FILES.has(filename)) {
      return res.status(404).json({
        error: 'File not available'
      });
    }

    const filePath = path.join(__dirname, 'uploads', filename);

    try {
      const data = await fs.readFile(filePath);
      res.send(data);
    } catch (error) {
      res.status(404).json({ error: 'File not found' });
    }
  }
);`,
    explanation: [
      '1. **Input Validation**: Validate filename format with regex',
      '2. **Sanitize Filename**: Use sanitize-filename to remove traversal sequences',
      '3. **path.resolve()**: Convert to absolute path to eliminate .. and .',
      '4. **Directory Restriction**: Verify resolved path is within allowed directory',
      '5. **File Type Check**: Ensure path points to a file, not directory',
      '6. **Authorization**: Verify user has permission to access this file',
      '7. **Whitelist When Possible**: For limited file sets, use explicit whitelists',
    ],
    securityPrinciples: [
      'Defense in Depth: Validation + Sanitization + Path Resolution + Directory Check',
      'Whitelist Over Blacklist: Explicit allowed directory and file types',
      'Principle of Least Privilege: User can only access their own files',
      'Fail Secure: Reject any path outside allowed directory',
    ],
    testCases: `describe('Path Traversal Protection', () => {
  test('should block directory traversal', async () => {
    const traversal = '../../etc/passwd';
    const response = await request(app)
      .get(\`/download/\${encodeURIComponent(traversal)}\`)
      .set('Authorization', 'Bearer token');

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('Invalid');
  });

  test('should sanitize filename', async () => {
    const malicious = '../../../etc/passwd';
    const sanitized = require('sanitize-filename')(malicious);

    expect(sanitized).not.toContain('..');
    expect(sanitized).not.toContain('/');
  });

  test('should enforce directory restriction', async () => {
    const uploadsDir = path.resolve(__dirname, 'uploads');
    const maliciousPath = path.resolve(uploadsDir, '../../etc/passwd');

    const isWithinUploads = maliciousPath.startsWith(uploadsDir + path.sep);
    expect(isWithinUploads).toBe(false);
  });

  test('should enforce authorization', async () => {
    const response = await request(app)
      .get('/download/other-user-file.pdf')
      .set('Authorization', 'Bearer non-owner-token');

    expect(response.status).toBe(403);
  });
});`,
    complianceReferences: [
      'OWASP A01:2021 - Broken Access Control',
      'CWE-22: Path Traversal',
      'NIST SP 800-53: AC-3 - Access Enforcement',
      'PCI DSS: 6.5.8 - Insecure Direct Object References',
    ],
    additionalResources: [
      'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html',
      'https://github.com/parshap/node-sanitize-filename',
      'https://nodejs.org/api/path.html#path_path_resolve_paths',
    ],
  },
}

/**
 * Comprehensive fix recommendations for SSRF vulnerabilities
 */
export const SSRF_FIXES: Record<string, FixRecommendation> = {
  urlValidation: {
    vulnerabilityType: 'Server-Side Request Forgery (SSRF)',
    title: 'Validate and restrict URLs to prevent SSRF attacks',
    description:
      'Never make HTTP requests to user-provided URLs without strict validation. Implement allowlists and block private IPs.',
    safeLibraries: ['validator', 'ipaddr.js', 'axios'],
    vulnerableCode: `// VULNERABLE CODE:
const axios = require('axios');

app.post('/fetch-url', async (req, res) => {
  const { url } = req.body;

  // VULNERABLE: No validation, allows SSRF
  const response = await axios.get(url);

  res.json({
    data: response.data
  });
});

// Attack examples:
// - http://169.254.169.254/latest/meta-data/ (AWS metadata)
// - http://localhost:6379/ (Redis)
// - file:///etc/passwd`,
    secureCode: `// SECURE IMPLEMENTATION:
const axios = require('axios');
const validator = require('validator');
const ipaddr = require('ipaddr.js');
const { URL } = require('url');
const dns = require('dns').promises;

// Allowed domains whitelist
const ALLOWED_DOMAINS = [
  'api.example.com',
  'cdn.example.com',
  // Add trusted external APIs
];

async function isPrivateIP(hostname) {
  try {
    // Resolve hostname to IP
    const addresses = await dns.resolve4(hostname);

    for (const address of addresses) {
      const addr = ipaddr.parse(address);

      // Check if IP is private
      if (
        addr.range() === 'private' ||
        addr.range() === 'loopback' ||
        addr.range() === 'linkLocal' ||
        addr.range() === 'uniqueLocal'
      ) {
        return true;
      }

      // Block cloud metadata endpoints
      if (address === '169.254.169.254') {
        return true;
      }
    }

    return false;
  } catch {
    // DNS resolution failed
    return true; // Fail secure
  }
}

app.post('/fetch-url',
  authenticate,
  rateLimiter({ max: 20, windowMs: 60000 }),
  async (req, res) => {
    try {
      const { url } = req.body;

      // 1. Validate URL format
      if (!validator.isURL(url, {
        protocols: ['http', 'https'],
        require_protocol: true,
      })) {
        return res.status(400).json({
          error: 'Invalid URL format'
        });
      }

      // 2. Parse URL
      let parsedUrl;
      try {
        parsedUrl = new URL(url);
      } catch {
        return res.status(400).json({
          error: 'Invalid URL'
        });
      }

      // 3. Block dangerous protocols
      if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
        console.warn(\`Blocked dangerous protocol: \${parsedUrl.protocol}\`);
        return res.status(400).json({
          error: 'Protocol not allowed'
        });
      }

      // 4. Check domain against whitelist
      if (!ALLOWED_DOMAINS.includes(parsedUrl.hostname)) {
        console.warn(\`Blocked non-whitelisted domain: \${parsedUrl.hostname}\`);
        return res.status(400).json({
          error: 'Domain not allowed'
        });
      }

      // 5. Check for private/internal IPs
      const isPrivate = await isPrivateIP(parsedUrl.hostname);
      if (isPrivate) {
        console.warn(\`Blocked private IP: \${parsedUrl.hostname}\`);
        return res.status(400).json({
          error: 'Access to private networks not allowed'
        });
      }

      // 6. Make request with strict timeout and size limits
      const response = await axios.get(url, {
        timeout: 5000, // 5 second timeout
        maxContentLength: 1024 * 1024, // 1MB max
        maxRedirects: 0, // No redirects
        validateStatus: (status) => status === 200, // Only 200 OK
        headers: {
          'User-Agent': 'YourApp/1.0'
        }
      });

      // 7. Sanitize response before sending to client
      const sanitizedData = {
        // Only return safe fields
        statusCode: response.status,
        contentType: response.headers['content-type'],
        // Don't return raw response, parse and validate first
      };

      console.info(\`URL fetched by user \${req.user.id}: \${url}\`);

      res.json(sanitizedData);

    } catch (error) {
      console.error('Fetch error:', error.message);

      if (error.code === 'ECONNABORTED') {
        return res.status(408).json({
          error: 'Request timed out'
        });
      }

      res.status(500).json({
        error: 'Fetch failed'
      });
    }
  }
);`,
    explanation: [
      '1. **Whitelist Allowed Domains**: Only permit requests to trusted domains',
      '2. **Block Private IPs**: Prevent access to 127.0.0.1, 10.0.0.0/8, 192.168.0.0/16, etc.',
      '3. **Block Cloud Metadata**: Prevent access to 169.254.169.254 (AWS, Azure, GCP)',
      '4. **DNS Resolution**: Resolve hostname to IP and check if private',
      '5. **Protocol Validation**: Only allow http:// and https://',
      '6. **Disable Redirects**: Prevent redirect-based bypasses',
      '7. **Timeouts and Size Limits**: Prevent DoS via slow/large responses',
    ],
    securityPrinciples: [
      'Defense in Depth: Protocol + Domain + IP + DNS validation',
      'Whitelist Over Blacklist: Explicit allowed domains',
      'Fail Secure: Block on DNS failure or unknown domain',
      'Principle of Least Privilege: Only fetch from necessary domains',
    ],
    testCases: `describe('SSRF Protection', () => {
  test('should block localhost', async () => {
    const response = await request(app)
      .post('/fetch-url')
      .set('Authorization', 'Bearer token')
      .send({ url: 'http://localhost:6379' });

    expect(response.status).toBe(400);
    expect(response.body.error).toContain('not allowed');
  });

  test('should block private IPs', async () => {
    const privateIPs = [
      'http://127.0.0.1',
      'http://192.168.1.1',
      'http://10.0.0.1',
      'http://169.254.169.254',
    ];

    for (const url of privateIPs) {
      const response = await request(app)
        .post('/fetch-url')
        .set('Authorization', 'Bearer token')
        .send({ url });

      expect(response.status).toBe(400);
    }
  });

  test('should block non-whitelisted domains', async () => {
    const response = await request(app)
      .post('/fetch-url')
      .set('Authorization', 'Bearer token')
      .send({ url: 'http://evil.com' });

    expect(response.status).toBe(400);
  });

  test('should allow whitelisted domains', async () => {
    const response = await request(app)
      .post('/fetch-url')
      .set('Authorization', 'Bearer token')
      .send({ url: 'https://api.example.com/data' });

    expect(response.status).toBe(200);
  });
});`,
    complianceReferences: [
      'OWASP A10:2021 - Server-Side Request Forgery',
      'CWE-918: Server-Side Request Forgery (SSRF)',
      'NIST SP 800-53: SC-7 - Boundary Protection',
    ],
    additionalResources: [
      'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html',
      'https://github.com/whitfin/ipaddr.js',
      'https://portswigger.net/web-security/ssrf',
    ],
  },
}

/**
 * Comprehensive fix recommendations for CSRF vulnerabilities
 */
export const CSRF_FIXES: Record<string, FixRecommendation> = {
  csrfTokens: {
    vulnerabilityType: 'Cross-Site Request Forgery (CSRF)',
    title: 'Implement CSRF tokens for state-changing operations',
    description:
      'Always use CSRF tokens for POST, PUT, DELETE, and PATCH requests. Validate token on server side.',
    safeLibraries: ['csurf', 'csrf'],
    vulnerableCode: `// VULNERABLE CODE:
app.post('/transfer-money', authenticate, (req, res) => {
  const { to, amount } = req.body;

  // VULNERABLE: No CSRF protection
  // Attacker can trigger this from evil.com with:
  // <form action="https://bank.com/transfer-money" method="POST">
  //   <input name="to" value="attacker-account">
  //   <input name="amount" value="10000">
  // </form>

  transferMoney(req.user.id, to, amount);

  res.json({ success: true });
});`,
    secureCode: `// SECURE IMPLEMENTATION:
const csrf = require('csurf');
const cookieParser = require('cookie-parser');

// Setup CSRF protection middleware
const csrfProtection = csrf({
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production', // HTTPS only in prod
    sameSite: 'strict', // Prevent cross-site cookie sending
  }
});

app.use(cookieParser());

// Generate and send CSRF token
app.get('/csrf-token', csrfProtection, (req, res) => {
  res.json({
    csrfToken: req.csrfToken()
  });
});

// Protect state-changing endpoints
app.post('/transfer-money',
  authenticate,
  csrfProtection, // Validate CSRF token
  async (req, res) => {
    try {
      const { to, amount } = req.body;

      // Validate inputs
      if (!to || !amount || amount <= 0) {
        return res.status(400).json({
          error: 'Invalid transfer details'
        });
      }

      // Additional security: Require re-authentication for large amounts
      if (amount > 10000) {
        const { password } = req.body;
        const isValid = await verifyPassword(req.user.id, password);

        if (!isValid) {
          return res.status(401).json({
            error: 'Password verification required for large transfers'
          });
        }
      }

      // Perform transfer
      await transferMoney(req.user.id, to, amount);

      console.info(\`Transfer: \${req.user.id} -> \${to}, amount: \${amount}\`);

      res.json({
        success: true,
        message: 'Transfer completed'
      });

    } catch (error) {
      console.error('Transfer error:', error.message);
      res.status(500).json({
        error: 'Transfer failed'
      });
    }
  }
);

// CLIENT-SIDE (React example):
function TransferForm() {
  const [csrfToken, setCsrfToken] = useState('');

  useEffect(() => {
    // Fetch CSRF token on component mount
    fetch('/csrf-token')
      .then(res => res.json())
      .then(data => setCsrfToken(data.csrfToken));
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();

    const response = await fetch('/transfer-money', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CSRF-Token': csrfToken, // Include CSRF token in header
      },
      credentials: 'include', // Include cookies
      body: JSON.stringify({
        to: toAccount,
        amount: amount,
      }),
    });

    // Handle response...
  };

  return (
    <form onSubmit={handleSubmit}>
      {/* Form fields */}
    </form>
  );
}

// Alternative: Double Submit Cookie pattern
app.post('/transfer-money',
  authenticate,
  (req, res, next) => {
    // Validate CSRF token from cookie matches header
    const tokenFromCookie = req.cookies.csrfToken;
    const tokenFromHeader = req.headers['x-csrf-token'];

    if (!tokenFromCookie || tokenFromCookie !== tokenFromHeader) {
      return res.status(403).json({
        error: 'Invalid CSRF token'
      });
    }

    next();
  },
  async (req, res) => {
    // Handle transfer...
  }
);`,
    explanation: [
      '1. **Use CSRF Middleware**: Libraries like csurf handle token generation and validation',
      '2. **SameSite Cookies**: Set cookies with SameSite=Strict or Lax',
      '3. **Token in Header or Body**: Send CSRF token in X-CSRF-Token header',
      '4. **Validate on Server**: Check token on every state-changing request',
      '5. **Re-authentication**: Require password for sensitive operations',
      '6. **Custom Headers**: X-Requested-With can also prevent simple CSRF',
    ],
    securityPrinciples: [
      'Defense in Depth: CSRF tokens + SameSite cookies + Re-authentication',
      'Synchronizer Token Pattern: Generate unique token per session',
      'Fail Secure: Reject requests without valid CSRF token',
    ],
    testCases: `describe('CSRF Protection', () => {
  test('should reject requests without CSRF token', async () => {
    const response = await request(app)
      .post('/transfer-money')
      .set('Authorization', 'Bearer token')
      .send({ to: 'account123', amount: 100 });

    expect(response.status).toBe(403);
  });

  test('should reject requests with invalid CSRF token', async () => {
    const response = await request(app)
      .post('/transfer-money')
      .set('Authorization', 'Bearer token')
      .set('CSRF-Token', 'invalid-token')
      .send({ to: 'account123', amount: 100 });

    expect(response.status).toBe(403);
  });

  test('should accept requests with valid CSRF token', async () => {
    // Get CSRF token
    const tokenRes = await request(app)
      .get('/csrf-token')
      .set('Authorization', 'Bearer token');

    const csrfToken = tokenRes.body.csrfToken;

    // Make request with token
    const response = await request(app)
      .post('/transfer-money')
      .set('Authorization', 'Bearer token')
      .set('CSRF-Token', csrfToken)
      .send({ to: 'account123', amount: 100 });

    expect(response.status).toBe(200);
  });
});`,
    complianceReferences: [
      'OWASP A01:2021 - Broken Access Control',
      'CWE-352: Cross-Site Request Forgery (CSRF)',
      'NIST SP 800-53: SC-8 - Transmission Confidentiality and Integrity',
      'PCI DSS: 6.5.9 - Cross-Site Request Forgery',
    ],
    additionalResources: [
      'https://github.com/expressjs/csurf',
      'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
      'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite',
    ],
  },
}

/**
 * Get fix recommendation for a specific vulnerability type
 */
export function getFixRecommendation(
  vulnerabilityType: string
): FixRecommendation | null {
  // Check all fix categories
  return (
    CODE_INJECTION_FIXES[vulnerabilityType] ||
    SQL_INJECTION_FIXES[vulnerabilityType] ||
    XSS_FIXES[vulnerabilityType] ||
    COMMAND_INJECTION_FIXES[vulnerabilityType] ||
    PATH_TRAVERSAL_FIXES[vulnerabilityType] ||
    SSRF_FIXES[vulnerabilityType] ||
    CSRF_FIXES[vulnerabilityType] ||
    null
  )
}

/**
 * Get all fix recommendations across all categories
 */
export function getAllFixRecommendations(): FixRecommendation[] {
  return [
    ...Object.values(CODE_INJECTION_FIXES),
    ...Object.values(SQL_INJECTION_FIXES),
    ...Object.values(XSS_FIXES),
    ...Object.values(COMMAND_INJECTION_FIXES),
    ...Object.values(PATH_TRAVERSAL_FIXES),
    ...Object.values(SSRF_FIXES),
    ...Object.values(CSRF_FIXES),
  ]
}

/**
 * Get fix recommendations by category
 */
export function getFixRecommendationsByCategory(category: string): FixRecommendation[] {
  switch (category.toLowerCase()) {
    case 'code_injection':
      return Object.values(CODE_INJECTION_FIXES)
    case 'sql_injection':
      return Object.values(SQL_INJECTION_FIXES)
    case 'xss':
    case 'cross_site_scripting':
      return Object.values(XSS_FIXES)
    case 'command_injection':
      return Object.values(COMMAND_INJECTION_FIXES)
    case 'path_traversal':
      return Object.values(PATH_TRAVERSAL_FIXES)
    case 'ssrf':
    case 'server_side_request_forgery':
      return Object.values(SSRF_FIXES)
    case 'csrf':
    case 'cross_site_request_forgery':
      return Object.values(CSRF_FIXES)
    default:
      return []
  }
}

/**
 * Search fix recommendations by keyword
 */
export function searchFixRecommendations(keyword: string): FixRecommendation[] {
  const lowerKeyword = keyword.toLowerCase()
  return getAllFixRecommendations().filter(
    (fix) =>
      fix.title.toLowerCase().includes(lowerKeyword) ||
      fix.description.toLowerCase().includes(lowerKeyword) ||
      fix.vulnerabilityType.toLowerCase().includes(lowerKeyword) ||
      fix.safeLibraries?.some((lib) => lib.toLowerCase().includes(lowerKeyword))
  )
}

/**
 * Get fix recommendations for a specific CWE ID
 */
export function getFixRecommendationsByCWE(cweId: string): FixRecommendation[] {
  return getAllFixRecommendations().filter((fix) =>
    fix.complianceReferences.some((ref) => ref.includes(cweId.toUpperCase()))
  )
}

/**
 * Get fix recommendations for a specific OWASP category
 */
export function getFixRecommendationsByOWASP(owaspCategory: string): FixRecommendation[] {
  return getAllFixRecommendations().filter((fix) =>
    fix.complianceReferences.some((ref) => ref.includes(owaspCategory))
  )
}

/**
 * Summary of available fix recommendations
 */
export function getFixRecommendationsSummary() {
  return {
    total: getAllFixRecommendations().length,
    categories: {
      codeInjection: Object.keys(CODE_INJECTION_FIXES).length,
      sqlInjection: Object.keys(SQL_INJECTION_FIXES).length,
      xss: Object.keys(XSS_FIXES).length,
      commandInjection: Object.keys(COMMAND_INJECTION_FIXES).length,
      pathTraversal: Object.keys(PATH_TRAVERSAL_FIXES).length,
      ssrf: Object.keys(SSRF_FIXES).length,
      csrf: Object.keys(CSRF_FIXES).length,
    },
    coverageByOWASP: {
      'A01:2021 - Broken Access Control': 2, // Path Traversal, CSRF
      'A03:2021 - Injection': 5, // Code, SQL, XSS, Command, Function Constructor
      'A08:2021 - Software and Data Integrity Failures': 1, // Deserialization
      'A10:2021 - Server-Side Request Forgery': 1, // SSRF
    },
  }
}
