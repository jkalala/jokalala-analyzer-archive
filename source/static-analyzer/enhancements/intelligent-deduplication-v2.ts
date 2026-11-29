/**
 * Intelligent Deduplication System V2
 *
 * Addresses the over-reporting issues identified in user testing:
 * - Groups findings by line + vulnerability type (not just category)
 * - Adds confidence scoring (0-1 scale)
 * - Language-aware fix recommendations
 * - Clear primary/secondary categorization
 * - Single comprehensive fix per unique vulnerability
 * - Context-aware false positive elimination
 */

import type { EnhancedSecurityIssue } from '../types'
import { contextAwareAnalyzer } from '../context-aware-analyzer'

export interface ConfidenceFactors {
  patternMatch: number // 0-1: How well it matches known patterns
  contextualEvidence: number // 0-1: Supporting evidence from code analysis
  falsePositiveHistory: number // 0-1: Historical accuracy of this pattern
  codeComplexity: number // 0-1: Confidence decreases with complexity
}

export interface UniqueVulnerability {
  id: string
  primaryCategory: string // Main vulnerability type
  secondaryCategories: string[] // Related categories (architectural, performance, etc.)
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  confidence: number // 0-1 scale
  confidenceFactors: ConfidenceFactors

  // Location info
  lines: number[]
  locations: Array<{
    line: number
    column?: number
    snippet: string
  }>

  // Classification
  cweId?: string
  owaspCategory?: string

  // Description
  title: string
  description: string
  evidence: string[] // Specific code patterns that triggered detection

  // Impact
  impacts: {
    security: string
    architectural?: string
    performance?: string
    business?: string
  }

  // Fix recommendation (language-specific)
  fix: LanguageSpecificFix

  // Metadata
  uniqueInstances: number // How many times this exact vulnerability appears
  consolidatedFrom: string[] // IDs of original findings
}

export interface LanguageSpecificFix {
  detectedLanguage: string // java, javascript, typescript, python, etc.
  confidence: number // 0-1: How confident we are about the language

  vulnerablePattern: string // What makes it vulnerable
  securePattern: string // How to fix it

  // Language-specific code examples
  vulnerableCode: string
  secureCode: string

  // Language-specific dependencies/frameworks
  requiredDependencies?: string[]
  frameworks?: string[] // e.g., ["Spring Boot", "JDBC Template"]

  explanation: string[]
  additionalOptions?: Array<{
    approach: string
    code: string
    pros: string[]
    cons: string[]
  }>
}

/**
 * Language detection patterns
 */
const LANGUAGE_PATTERNS = {
  java: {
    patterns: [
      /public\s+class\s+/,
      /private\s+\w+\s+\w+\s*\(/,
      /import\s+java\./,
      /import\s+javax\./,
      /@\w+\s*$/m, // Annotations
      /System\.out\.println/,
      /throws\s+\w+Exception/,
      /jdbcTemplate/i,
      /PreparedStatement/i,
      /String\s+\w+\s*=/,
      /void\s+\w+\s*\(/,
    ],
    extensions: ['.java'],
  },
  javascript: {
    patterns: [
      /const\s+\w+\s*=\s*require\(/,
      /async\s+\(\s*\)/,
      /=>/, // Arrow functions
      /\.then\(/,
      /app\.(get|post|put|delete)/,
      /require\(['"]/,
      /module\.exports/,
      /const\s+.*=.*require/,
    ],
    extensions: ['.js', '.mjs'],
  },
  typescript: {
    patterns: [
      /:\s*(string|number|boolean|any)/,
      /interface\s+\w+/,
      /type\s+\w+\s*=/,
      /import.*from\s+['"]/,
    ],
    extensions: ['.ts', '.tsx'],
  },
  python: {
    patterns: [
      /def\s+\w+\s*\(/,
      /import\s+\w+/,
      /from\s+\w+\s+import/,
      /print\(/,
      /#.*$/m, // Python comments
      /\w+\.args\.get\(/,
      /cursor\.(execute|fetchall)/,
      /f["'].*\{/, // f-strings (simplified pattern without s flag)
      // Security-relevant Python patterns
      /yaml\.load\(/,
      /yaml\.safe_load\(/,
      /pickle\.loads?\(/,
      /subprocess\.(run|call|Popen)\(/,
      /os\.(system|popen)\(/,
      /eval\(/,
      /exec\(/,
      /shell\s*=\s*True/,
      /sqlite3/,
      /psycopg2/,
      /pymysql/,
      /__import__\(/,
      /\.get\(['"]password['"]\)/,
      /\.get\(['"]secret['"]\)/,
      /hashlib\.(md5|sha1)\(/,
      /random\.random\(/,
      /open\s*\([^)]*,\s*['"]r/,
    ],
    extensions: ['.py'],
  },
  cpp: {
    patterns: [
      /#include\s+<\w+>/,
      /#include\s+"\w+\.h"/,
      /class\s+\w+\s*\{/,
      /void\s+\w+\s*\(.*\)\s*\{/,
      /const\s+char\s*\*/,
      /strcpy|strcat|sprintf|printf/,
      /delete\s+\w+/,
      /new\s+\w+/,
      /public:|private:|protected:/,
      /::/,  // Scope resolution operator
    ],
    extensions: ['.cpp', '.cc', '.cxx', '.c', '.h', '.hpp'],
  },
  c: {
    patterns: [
      /#include\s+<\w+\.h>/,
      /stdio\.h|string\.h|stdlib\.h/,
      /printf\(/,
      /malloc|free|calloc/,
      /struct\s+\w+\s*\{/,
    ],
    extensions: ['.c', '.h'],
  },
  csharp: {
    patterns: [
      /using\s+System/,
      /namespace\s+/,
      /class\s+\w+\s*:/,
      /\[HttpGet\]/,
    ],
    extensions: ['.cs'],
  },
  go: {
    patterns: [
      /package\s+main/,
      /func\s+\w+\s*\(/,
      /import\s+\(/,
      /:=\s*/,
    ],
    extensions: ['.go'],
  },
  php: {
    patterns: [
      /<\?php/,
      /\$\w+\s*=/,
      /function\s+\w+\s*\(/,
      /->/, // Object operator (but only if no :: or #include)
      /echo\s+/,
    ],
    extensions: ['.php'],
  },
}

/**
 * Detect programming language from code
 */
export function detectLanguage(code: string, filename?: string): { language: string; confidence: number } {
  const scores: Record<string, number> = {}

  // Check file extension first (high confidence)
  if (filename) {
    for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
      for (const ext of config.extensions) {
        if (filename.endsWith(ext)) {
          scores[lang] = (scores[lang] || 0) + 0.4
        }
      }
    }
  }

  // Check code patterns
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    let patternMatches = 0
    for (const pattern of config.patterns) {
      if (pattern.test(code)) {
        patternMatches++
      }
    }

    // Score based on percentage of patterns matched
    const patternScore = patternMatches / config.patterns.length
    scores[lang] = (scores[lang] || 0) + (patternScore * 0.6)
  }

  // Disambiguation rules to prevent misidentification

  // If we see #include, it's C/C++, not PHP
  if (/#include/.test(code)) {
    scores['php'] = 0
    scores['java'] = 0
  }

  // If we see <?php, it's definitely PHP
  if (/<\?php/.test(code)) {
    scores['cpp'] = 0
    scores['c'] = 0
  }

  // Strong C++ indicators
  if (/class\s+\w+\s*\{.*public:|private:|protected:/.test(code) || /::/.test(code)) {
    scores['php'] = Math.max(0, (scores['php'] || 0) - 0.3)
    scores['cpp'] = (scores['cpp'] || 0) + 0.2
  }

  // Strong Python indicators (f-strings, def keyword)
  if (/def\s+\w+\s*\(/.test(code) && /f["'].*\{/.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.2
  }

  // Python security-specific patterns (very strong indicators)
  if (/yaml\.load\(|pickle\.loads?\(|subprocess\.(run|call|Popen)/.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.35
    scores['javascript'] = Math.max(0, (scores['javascript'] || 0) - 0.2)
  }

  // Python import style
  if (/^import\s+(sqlite3|os|subprocess|pickle|yaml|hashlib)/m.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.3
    scores['javascript'] = Math.max(0, (scores['javascript'] || 0) - 0.2)
    scores['java'] = Math.max(0, (scores['java'] || 0) - 0.2)
  }

  // Python from...import style
  if (/^from\s+(flask|django|fastapi|requests)\s+import/m.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.3
  }

  // Python shell=True pattern
  if (/shell\s*=\s*True/.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.25
  }

  // Python cursor.execute pattern
  if (/cursor\.execute\(/.test(code)) {
    scores['python'] = (scores['python'] || 0) + 0.2
  }

  // Strong Java indicators (import javax/java packages)
  if (/import\s+(java|javax)\./.test(code)) {
    scores['java'] = (scores['java'] || 0) + 0.2
    scores['javascript'] = Math.max(0, (scores['javascript'] || 0) - 0.2)
  }

  // Strong JavaScript indicators (require statements)
  if (/require\(['"]\w+['"]\)/.test(code) && /const\s+/.test(code)) {
    scores['javascript'] = (scores['javascript'] || 0) + 0.2
    scores['java'] = Math.max(0, (scores['java'] || 0) - 0.2)
  }

  // Find highest scoring language
  let bestLang = 'unknown'
  let bestScore = 0

  for (const [lang, score] of Object.entries(scores)) {
    if (score > bestScore) {
      bestScore = score
      bestLang = lang
    }
  }

  return {
    language: bestLang,
    confidence: Math.min(bestScore, 1.0),
  }
}

/**
 * Generate Java-specific SQL injection fix
 */
function generateJavaSQLInjectionFix(code: string): LanguageSpecificFix {
  const usesJdbcTemplate = /jdbcTemplate/i.test(code)
  const usesSpring = /@(Service|Repository|Component)/m.test(code)

  const secureOptions: Array<{
    approach: string
    code: string
    pros: string[]
    cons: string[]
  }> = []

  // Option 1: PreparedStatement (Standard JDBC)
  secureOptions.push({
    approach: 'PreparedStatement (Standard JDBC)',
    code: `// Secure: Use PreparedStatement with parameter binding
public User getUser(String userId) throws SQLException {
    String query = "SELECT * FROM users WHERE id = ?";

    try (PreparedStatement stmt = connection.prepareStatement(query)) {
        stmt.setString(1, userId); // Parameter binding prevents injection

        try (ResultSet rs = stmt.executeQuery()) {
            if (rs.next()) {
                return mapResultSetToUser(rs);
            }
        }
    }

    return null;
}

private User mapResultSetToUser(ResultSet rs) throws SQLException {
    User user = new User();
    user.setId(rs.getString("id"));
    user.setName(rs.getString("name"));
    user.setEmail(rs.getString("email"));
    return user;
}`,
    pros: [
      'Native JDBC - no additional dependencies',
      'Fine-grained control over SQL',
      'Well-understood standard approach',
    ],
    cons: [
      'More verbose - requires manual ResultSet mapping',
      'Need to manage connection lifecycle',
      'Boilerplate code for simple queries',
    ],
  })

  // Option 2: JdbcTemplate (Spring JDBC)
  if (usesJdbcTemplate || usesSpring) {
    secureOptions.push({
      approach: 'JdbcTemplate with RowMapper (Spring JDBC)',
      code: `// Secure: Use JdbcTemplate with parameter binding
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {
    private final JdbcTemplate jdbcTemplate;

    public UserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public User getUser(String userId) {
        String query = "SELECT * FROM users WHERE id = ?";

        // Parameter binding with ?  placeholders
        return jdbcTemplate.queryForObject(
            query,
            userRowMapper(),
            userId // Automatically escaped by Spring
        );
    }

    private RowMapper<User> userRowMapper() {
        return (rs, rowNum) -> {
            User user = new User();
            user.setId(rs.getString("id"));
            user.setName(rs.getString("name"));
            user.setEmail(rs.getString("email"));
            return user;
        };
    }
}`,
      pros: [
        'Spring framework integration',
        'Automatic resource management',
        'Less boilerplate with RowMapper',
        'Built-in connection pooling',
      ],
      cons: [
        'Requires Spring dependency',
        'Adds framework coupling',
      ],
    })
  }

  // Option 3: JPA/Hibernate (ORM)
  secureOptions.push({
    approach: 'JPA with Named Parameters (Hibernate/JPA)',
    code: `// Secure: Use JPA with named parameters
import javax.persistence.*;

@Repository
public class UserRepository {
    @PersistenceContext
    private EntityManager entityManager;

    public User getUser(String userId) {
        // Named parameter :userId is automatically escaped
        TypedQuery<User> query = entityManager.createQuery(
            "SELECT u FROM User u WHERE u.id = :userId",
            User.class
        );

        query.setParameter("userId", userId);

        try {
            return query.getSingleResult();
        } catch (NoResultException e) {
            return null;
        }
    }
}

// Even better: Use Spring Data JPA Repository
@Repository
public interface UserRepository extends JpaRepository<User, String> {
    // Method name convention generates safe query automatically
    Optional<User> findById(String id);

    // Or use @Query annotation with named parameters
    @Query("SELECT u FROM User u WHERE u.id = :userId")
    Optional<User> findByUserId(@Param("userId") String userId);
}`,
    pros: [
      'Highest level of abstraction',
      'Type-safe queries',
      'Automatic SQL generation',
      'Built-in caching and optimization',
      'Spring Data JPA eliminates boilerplate',
    ],
    cons: [
      'Adds ORM dependency (Hibernate)',
      'Learning curve for JPA',
      'Less control over generated SQL',
    ],
  })

  return {
    detectedLanguage: 'java',
    confidence: 0.95,

    vulnerablePattern: 'String concatenation in SQL query',
    securePattern: 'Parameterized queries with ? or named parameters',

    vulnerableCode: `// VULNERABLE: String concatenation allows SQL injection
public User getUser(String userId) {
    // Attacker can inject: ' OR '1'='1
    String query = "SELECT * FROM users WHERE id = '" + userId + "'";
    return jdbcTemplate.queryForObject(query, User.class);
}

// STILL VULNERABLE: PreparedStatement with concatenation
public User getUserV2(String userId) throws SQLException {
    // PreparedStatement doesn't help if query is already concatenated!
    String query = "SELECT * FROM users WHERE id = '" + userId + "'";
    PreparedStatement stmt = connection.prepareStatement(query);
    return executeQuery(stmt);
}`,

    secureCode: secureOptions[0].code, // Default to PreparedStatement

    requiredDependencies: usesSpring ? [
      'org.springframework:spring-jdbc',
      'org.springframework.boot:spring-boot-starter-data-jpa',
    ] : [],

    frameworks: usesSpring ? [
      'Spring JDBC',
      'Spring Data JPA',
      'Hibernate',
    ] : [
      'JDBC (java.sql.*)',
    ],

    explanation: [
      '✅ Use parameterized queries with ? placeholders',
      '✅ Call setString(), setInt(), etc. to bind parameters',
      '✅ Never concatenate user input into SQL strings',
      '✅ Use ORM frameworks (JPA/Hibernate) for additional safety',
      '⚠️ PreparedStatement only helps if you use parameter binding',
      '❌ Do NOT: "... WHERE id = \'" + userId + "\'"',
      '✅ Do: "... WHERE id = ?" then stmt.setString(1, userId)',
    ],

    additionalOptions: secureOptions,
  }
}

/**
 * Generate language-specific fix for any vulnerability
 */
export function generateLanguageSpecificFix(
  vulnerabilityType: string,
  code: string,
  detectedLanguage: string
): LanguageSpecificFix {
  // SQL Injection fixes
  if (vulnerabilityType.includes('sql') || vulnerabilityType.includes('injection')) {
    if (detectedLanguage === 'java') {
      return generateJavaSQLInjectionFix(code)
    }

    // Add JavaScript/TypeScript SQL injection fix
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.9,
        vulnerablePattern: 'String template/concatenation in SQL query',
        securePattern: 'Parameterized queries with $1, $2 placeholders',
        vulnerableCode: `// VULNERABLE: String interpolation in SQL
const userId = req.params.id;
const query = \`SELECT * FROM users WHERE id = '\${userId}'\`;
const result = await db.query(query);`,
        secureCode: `// SECURE: Use parameterized queries
const userId = req.params.id;

// PostgreSQL with pg library
const query = 'SELECT * FROM users WHERE id = $1';
const result = await db.query(query, [userId]);

// MySQL with mysql2
const query = 'SELECT * FROM users WHERE id = ?';
const [rows] = await db.execute(query, [userId]);

// Or use an ORM (Prisma, TypeORM, Sequelize)
const user = await prisma.user.findUnique({
  where: { id: userId } // Automatically parameterized
});`,
        requiredDependencies: ['pg', 'mysql2', 'or an ORM (prisma, typeorm, sequelize)'],
        frameworks: ['pg (PostgreSQL)', 'mysql2', 'Prisma ORM', 'TypeORM'],
        explanation: [
          '✅ Use $1, $2 placeholders (PostgreSQL) or ? (MySQL)',
          '✅ Pass parameters as array in second argument',
          '✅ Use ORMs for automatic parameterization',
          '❌ Never use template literals or concatenation for SQL',
        ],
      }
    }

    // Python SQL Injection fix
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage,
        confidence: 0.9,
        vulnerablePattern: 'String formatting/concatenation in SQL query',
        securePattern: 'Parameterized queries with ? placeholders or ORM',
        vulnerableCode: `# VULNERABLE: f-strings or % formatting in SQL
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)  # SQL Injection risk!`,
        secureCode: `# SECURE: Use parameterized queries
def get_user(user_id):
    # Option 1: sqlite3 with parameter binding
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))

    # Option 2: Use SQLAlchemy ORM
    user = session.query(User).filter(User.id == user_id).first()

    # Option 3: Django ORM
    user = User.objects.get(id=user_id)`,
        requiredDependencies: ['sqlite3 (built-in)', 'sqlalchemy', 'django'],
        frameworks: ['sqlite3', 'SQLAlchemy', 'Django ORM', 'Flask-SQLAlchemy'],
        explanation: [
          '✅ Use ? placeholders with parameter tuple',
          '✅ Use ORM (SQLAlchemy, Django) for automatic parameterization',
          '❌ Never use f-strings or % formatting for SQL queries',
          '⚠️ Always pass parameters as tuple in execute()',
        ],
      }
    }
  }

  // Buffer Overflow and memory safety issues (C/C++)
  if (vulnerabilityType.includes('buffer') || vulnerabilityType.includes('overflow') ||
      vulnerabilityType.includes('format_string') || vulnerabilityType.includes('use_after_free')) {
    if (detectedLanguage === 'cpp' || detectedLanguage === 'c') {
      return {
        detectedLanguage,
        confidence: 0.85,
        vulnerablePattern: 'Unsafe C functions (strcpy, sprintf, etc.)',
        securePattern: 'Use safe alternatives with bounds checking',
        vulnerableCode: `// VULNERABLE: Unsafe C functions
void processUsername(const char* input) {
    char buffer[64];
    strcpy(buffer, input);  // Buffer overflow!
    printf(buffer);  // Format string vulnerability!
}`,
        secureCode: `// SECURE: Use safe functions with bounds checking
void processUsername(const char* input) {
    char buffer[64];

    // Use strncpy with explicit null termination
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\\0';

    // Use snprintf with size limit
    printf("%s", buffer);  // Safe: format string specified

    // Modern C++: Use std::string
    std::string safeBuffer(input);
    if (safeBuffer.length() > 63) {
        safeBuffer = safeBuffer.substr(0, 63);
    }
    std::cout << safeBuffer << std::endl;
}`,
        requiredDependencies: [],
        frameworks: ['C++ STL', 'std::string'],
        explanation: [
          '✅ Replace strcpy with strncpy + null termination',
          '✅ Replace sprintf with snprintf',
          '✅ Always specify format strings in printf-family functions',
          '✅ Modern C++: Use std::string instead of char arrays',
          '❌ Never use strcpy, strcat, sprintf, gets',
          '⚠️ Always null-terminate strings manually with strncpy',
        ],
        additionalOptions: [
          {
            approach: 'Modern C++17/20 with std::string_view',
            code: `#include <string_view>
#include <iostream>

void processUsername(std::string_view input) {
    // Automatic bounds checking
    if (input.length() > 63) {
        input = input.substr(0, 63);
    }

    std::cout << "Processing: " << input << std::endl;
}`,
            pros: ['Zero-copy performance', 'Built-in bounds checking', 'Modern C++ best practice'],
            cons: ['Requires C++17 or later', 'Learning curve for legacy code'],
          },
          {
            approach: 'SaferCPlusPlus library',
            code: `#include "msestringview.h"

void processUsername(mse::TStringView<char> input) {
    // Memory-safe string operations
    auto safeStr = mse::make_string(input);
    std::cout << "Processing: " << safeStr << std::endl;
}`,
            pros: ['Drop-in replacements for unsafe functions', 'Runtime bounds checking'],
            cons: ['Third-party library dependency', 'Performance overhead'],
          },
        ],
      }
    }
  }

  // Command Injection (JavaScript/Node.js)
  if (vulnerabilityType.includes('command') || vulnerabilityType.includes('injection')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.9,
        vulnerablePattern: 'Template literals in shell commands',
        securePattern: 'Use execFile with argument array or input validation',
        vulnerableCode: `// VULNERABLE: User input in command string
const cmd = \`tar -czf backup_\${filename}.\${format} /data\`;
exec(cmd, (error, stdout) => { ... });`,
        secureCode: `// SECURE: Use execFile with separate arguments
const { execFile } = require('child_process');

// Option 1: Use execFile with array of arguments
execFile('tar', ['-czf', \`backup_\${filename}.\${format}\`, '/data'],
    (error, stdout) => {
        if (error) {
            return res.status(500).json({ error: error.message });
        }
        res.json({ success: true });
    }
);

// Option 2: Validate input with allowlist
const allowedFormats = ['tar', 'gz', 'zip'];
if (!allowedFormats.includes(format)) {
    return res.status(400).json({ error: 'Invalid format' });
}`,
        requiredDependencies: ['child_process (built-in)'],
        frameworks: ['Node.js child_process'],
        explanation: [
          '✅ Use execFile() instead of exec()',
          '✅ Pass command arguments as array, not string',
          '✅ Validate user input against allowlist',
          '❌ Never use exec() with user input',
          '⚠️ Consider alternatives like libraries instead of shell commands',
        ],
      }
    }
  }

  // Path Traversal
  if (vulnerabilityType.includes('path') || vulnerabilityType.includes('traversal')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.9,
        vulnerablePattern: 'Direct concatenation of user input in file paths',
        securePattern: 'Use path.join() with validation and sanitization',
        vulnerableCode: `// VULNERABLE: Direct concatenation
const filePath = './uploads/' + req.params.filename;
const content = fs.readFileSync(filePath, 'utf8');`,
        secureCode: `// SECURE: Validate and sanitize paths
const path = require('path');
const fs = require('fs');

// Option 1: Sanitize and validate
const filename = path.basename(req.params.filename); // Remove path components
const uploadsDir = path.resolve('./uploads');
const filePath = path.join(uploadsDir, filename);

// Ensure file is within uploads directory
if (!filePath.startsWith(uploadsDir)) {
    return res.status(400).json({ error: 'Invalid path' });
}

// Check file exists and is a file (not directory)
if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const content = fs.readFileSync(filePath, 'utf8');
    res.send(content);
}`,
        requiredDependencies: ['path (built-in)', 'fs (built-in)'],
        frameworks: ['Node.js path', 'Node.js fs'],
        explanation: [
          '✅ Use path.basename() to strip directory components',
          '✅ Use path.join() and path.resolve() for safe path construction',
          '✅ Verify resolved path is within allowed directory',
          '❌ Never directly concatenate user input into paths',
          '⚠️ Always validate file type and permissions',
        ],
      }
    }
  }

  // Missing Authentication/Authorization (JavaScript/Node.js/Express.js)
  if (vulnerabilityType.includes('auth') || vulnerabilityType.includes('middleware')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      // Check if it's Express.js-related
      if (code.includes('app.get') || code.includes('app.post') || code.includes('router.')) {
        return {
          detectedLanguage,
          confidence: 0.85,
          vulnerablePattern: 'Route handler without authentication middleware',
          securePattern: 'Add authentication middleware before route handlers',
          vulnerableCode: `// VULNERABLE: No authentication
app.get('/api/user/:id', (req, res) => {
  const user = getUserById(req.params.id);
  res.json(user); // Anyone can access any user data
});`,
          secureCode: `// SECURE: Authentication middleware
const express = require('express');
const jwt = require('jsonwebtoken');

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Protected route
app.get('/api/user/:id', authenticateToken, (req, res) => {
  // Verify user can only access their own data
  if (req.user.id !== parseInt(req.params.id)) {
    return res.status(403).json({ error: 'Access denied' });
  }
  const user = getUserById(req.params.id);
  res.json(user);
});`,
          requiredDependencies: ['jsonwebtoken', 'express'],
          frameworks: ['Express.js', 'JWT'],
          explanation: [
            '✅ Implement authentication middleware using JWT or sessions',
            '✅ Verify user identity before allowing access',
            '✅ Add authorization checks (users can only access their own data)',
            '✅ Return 401 for missing auth, 403 for insufficient permissions',
            '⚠️ Never trust user input for access control decisions',
          ],
        }
      }
    }
  }

  // Missing Input Validation (JavaScript/Node.js/Express.js)
  if (vulnerabilityType.includes('validation') || vulnerabilityType.includes('input')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.85,
        vulnerablePattern: 'User input consumed without validation',
        securePattern: 'Validate and sanitize all user input',
        vulnerableCode: `// VULNERABLE: No input validation
app.post('/api/user', (req, res) => {
  const { name, email, age } = req.body;
  createUser(name, email, age); // No validation!
  res.json({ success: true });
});`,
        secureCode: `// SECURE: Input validation with express-validator
const { body, validationResult } = require('express-validator');

app.post('/api/user',
  // Validation middleware
  [
    body('name')
      .trim()
      .isLength({ min: 2, max: 50 })
      .withMessage('Name must be 2-50 characters'),
    body('email')
      .isEmail()
      .normalizeEmail()
      .withMessage('Must be valid email'),
    body('age')
      .isInt({ min: 18, max: 120 })
      .withMessage('Age must be between 18-120'),
  ],
  (req, res) => {
    // Check validation results
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { name, email, age } = req.body;
    createUser(name, email, age); // Safe - validated!
    res.json({ success: true });
  }
);`,
        requiredDependencies: ['express-validator'],
        frameworks: ['Express.js', 'express-validator'],
        explanation: [
          '✅ Use express-validator to validate all input',
          '✅ Check for validation errors before processing',
          '✅ Sanitize input (trim, normalize)',
          '✅ Return 400 Bad Request with specific error messages',
          '⚠️ Validate on server-side even if client validates',
        ],
      }
    }
  }

  // Missing Security Headers (JavaScript/Node.js/Express.js)
  if (vulnerabilityType.includes('header') || vulnerabilityType.includes('helmet')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.85,
        vulnerablePattern: 'Missing security headers',
        securePattern: 'Use Helmet.js to set security headers',
        vulnerableCode: `// VULNERABLE: No security headers
const express = require('express');
const app = express();

app.get('/', (req, res) => {
  res.send('Hello'); // Missing security headers!
});`,
        secureCode: `// SECURE: Helmet.js sets security headers
const express = require('express');
const helmet = require('helmet');
const app = express();

// Apply Helmet middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'https:'],
    },
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true,
  },
}));

app.get('/', (req, res) => {
  res.send('Hello'); // Headers automatically set!
});`,
        requiredDependencies: ['helmet'],
        frameworks: ['Express.js', 'Helmet.js'],
        explanation: [
          '✅ Use Helmet.js to automatically set security headers',
          '✅ Configure Content Security Policy (CSP)',
          '✅ Enable HTTP Strict Transport Security (HSTS)',
          '✅ Prevent clickjacking with X-Frame-Options',
          '⚠️ Test CSP carefully to avoid breaking functionality',
        ],
      }
    }
  }

  // Missing Rate Limiting (JavaScript/Node.js/Express.js)
  if (vulnerabilityType.includes('rate') || vulnerabilityType.includes('limit') || vulnerabilityType.includes('abuse')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.85,
        vulnerablePattern: 'No rate limiting on sensitive endpoints',
        securePattern: 'Implement rate limiting to prevent abuse',
        vulnerableCode: `// VULNERABLE: No rate limiting
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  // Attacker can try unlimited passwords!
  if (validateCredentials(username, password)) {
    res.json({ token: generateToken(username) });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});`,
        secureCode: `// SECURE: Rate limiting with express-rate-limit
const rateLimit = require('express-rate-limit');

// General rate limiter
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per window
  message: 'Too many requests, please try again later',
});

// Strict rate limiter for login
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // Only 5 login attempts per window
  message: 'Too many login attempts, please try again later',
  skipSuccessfulRequests: true, // Don't count successful logins
});

// Apply to all API routes
app.use('/api/', apiLimiter);

// Apply strict limit to login
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  if (validateCredentials(username, password)) {
    res.json({ token: generateToken(username) });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});`,
        requiredDependencies: ['express-rate-limit'],
        frameworks: ['Express.js', 'express-rate-limit'],
        explanation: [
          '✅ Use express-rate-limit for API protection',
          '✅ Set strict limits on sensitive endpoints (login, registration)',
          '✅ Use different limits for different endpoint types',
          '✅ Consider skipSuccessfulRequests for login endpoints',
          '⚠️ Combine with CAPTCHA for additional protection',
        ],
      }
    }
  }

  // Missing Error Handling (JavaScript/Node.js)
  if (vulnerabilityType.includes('error') || vulnerabilityType.includes('exception')) {
    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.8,
        vulnerablePattern: 'Poor error handling exposes internal details',
        securePattern: 'Handle errors without exposing sensitive information',
        vulnerableCode: `// VULNERABLE: Exposes stack traces
app.get('/api/data', (req, res) => {
  try {
    const data = getData();
    res.json(data);
  } catch (error) {
    // Exposes internal paths, database structure, etc.
    res.status(500).json({ error: error.message, stack: error.stack });
  }
});`,
        secureCode: `// SECURE: Generic error messages for users
const logger = require('./logger'); // Winston, Pino, etc.

app.get('/api/data', async (req, res) => {
  try {
    const data = await getData();
    res.json(data);
  } catch (error) {
    // Log full error for developers
    logger.error('Error fetching data:', {
      error: error.message,
      stack: error.stack,
      user: req.user?.id,
      timestamp: new Date(),
    });

    // Return generic message to user
    res.status(500).json({
      error: 'An error occurred while fetching data',
      requestId: req.id, // For support reference
    });
  }
});

// Global error handler
app.use((err, req, res, next) => {
  logger.error('Unhandled error:', err);

  // Don't expose error details in production
  if (process.env.NODE_ENV === 'production') {
    res.status(500).json({ error: 'Internal server error' });
  } else {
    res.status(500).json({ error: err.message, stack: err.stack });
  }
});`,
        requiredDependencies: ['winston or pino (logging)'],
        frameworks: ['Express.js', 'Winston/Pino'],
        explanation: [
          '✅ Log errors internally with full details',
          '✅ Return generic error messages to users',
          '✅ Never expose stack traces in production',
          '✅ Include request ID for support tracking',
          '⚠️ Different error handling for development vs production',
        ],
      }
    }
  }

  // Insecure Deserialization fixes
  if (vulnerabilityType.includes('deserialization') || vulnerabilityType.includes('insecure_deserialization')) {
    if (detectedLanguage === 'python') {
      const isYaml = code.includes('yaml.load') || vulnerabilityType.includes('yaml')
      const isPickle = code.includes('pickle') || vulnerabilityType.includes('pickle')

      if (isYaml) {
        return {
          detectedLanguage: 'python',
          confidence: 0.95,
          vulnerablePattern: 'yaml.load() without SafeLoader can execute arbitrary code',
          securePattern: 'Use yaml.safe_load() or specify SafeLoader',
          vulnerableCode: `# VULNERABLE: yaml.load() without SafeLoader
import yaml

def load_config(user_input):
    config = yaml.load(user_input)  # Arbitrary code execution!
    return config`,
          secureCode: `# SECURE: Use yaml.safe_load() or SafeLoader
import yaml

def load_config(user_input):
    # Option 1: Use safe_load() (recommended)
    config = yaml.safe_load(user_input)

    # Option 2: Explicitly specify SafeLoader
    config = yaml.load(user_input, Loader=yaml.SafeLoader)

    # Option 3: For full YAML 1.1 support with safety
    config = yaml.load(user_input, Loader=yaml.FullLoader)

    return config`,
          requiredDependencies: ['pyyaml'],
          frameworks: ['PyYAML'],
          explanation: [
            '✅ Use yaml.safe_load() for untrusted input (recommended)',
            '✅ Or explicitly specify Loader=yaml.SafeLoader',
            '❌ Never use yaml.load() without specifying a safe Loader',
            '⚠️ yaml.load() can execute arbitrary Python code via YAML tags',
            '📚 See: https://pyyaml.org/wiki/PyYAMLDocumentation#loading-yaml',
          ],
        }
      }

      if (isPickle) {
        return {
          detectedLanguage: 'python',
          confidence: 0.95,
          vulnerablePattern: 'pickle.loads() on untrusted data can execute arbitrary code',
          securePattern: 'Avoid pickle for untrusted data; use JSON or implement validation',
          vulnerableCode: `# VULNERABLE: pickle.loads() on untrusted data
import pickle

def load_user_data(serialized_data):
    data = pickle.loads(serialized_data)  # Arbitrary code execution!
    return data`,
          secureCode: `# SECURE: Avoid pickle for untrusted data
import json
import hmac
import hashlib

# Option 1: Use JSON instead (recommended for most cases)
def load_user_data_json(serialized_data):
    data = json.loads(serialized_data)  # Safe - no code execution
    return data

# Option 2: If pickle is required, validate with HMAC signature
SECRET_KEY = os.environ.get('PICKLE_SECRET_KEY')

def load_trusted_pickle(serialized_data, signature):
    # Verify signature before unpickling
    expected_sig = hmac.new(SECRET_KEY.encode(), serialized_data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_sig):
        raise ValueError("Invalid signature - data may be tampered")

    return pickle.loads(serialized_data)

# Option 3: Use restricted unpickler
import io
class RestrictedUnpickler(pickle.Unpickler):
    ALLOWED_CLASSES = {'collections': {'OrderedDict'}, 'builtins': {'dict', 'list'}}

    def find_class(self, module, name):
        if module in self.ALLOWED_CLASSES and name in self.ALLOWED_CLASSES[module]:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"Forbidden class: {module}.{name}")`,
          requiredDependencies: [],
          frameworks: ['Python stdlib'],
          explanation: [
            '✅ Use JSON instead of pickle for untrusted data',
            '✅ If pickle is required, implement HMAC signature validation',
            '✅ Consider using a restricted unpickler for whitelisted classes',
            '❌ Never unpickle data from untrusted sources',
            '⚠️ pickle can execute arbitrary code during deserialization',
            '📚 See: https://docs.python.org/3/library/pickle.html#restricting-globals',
          ],
        }
      }

      // Generic deserialization
      return {
        detectedLanguage: 'python',
        confidence: 0.85,
        vulnerablePattern: 'Insecure deserialization of untrusted data',
        securePattern: 'Use safe serialization formats like JSON',
        vulnerableCode: code || `# VULNERABLE: Deserializing untrusted data
data = some_deserialize_function(user_input)`,
        secureCode: `# SECURE: Use JSON for untrusted data
import json

def load_data(user_input):
    try:
        data = json.loads(user_input)
        # Validate structure
        if not isinstance(data, dict):
            raise ValueError("Expected dict")
        return data
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")`,
        requiredDependencies: [],
        frameworks: ['Python stdlib'],
        explanation: [
          '✅ Use JSON for data from untrusted sources',
          '✅ Validate structure after deserialization',
          '❌ Avoid pickle, yaml.load(), marshal for untrusted data',
          '⚠️ Many deserialization formats can execute code',
        ],
      }
    }
  }

  // Code Injection fixes (eval, exec)
  if (vulnerabilityType.includes('code_injection') || vulnerabilityType.includes('code injection')) {
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage: 'python',
        confidence: 0.95,
        vulnerablePattern: 'eval() or exec() with user input allows arbitrary code execution',
        securePattern: 'Use ast.literal_eval() for safe evaluation or avoid dynamic code execution',
        vulnerableCode: `# VULNERABLE: eval() or exec() with user input
def calculate(user_expression):
    result = eval(user_expression)  # Arbitrary code execution!
    return result

def run_code(user_code):
    exec(user_code)  # Arbitrary code execution!`,
        secureCode: `# SECURE: Use ast.literal_eval() or avoid dynamic execution
import ast
import operator

# Option 1: Use ast.literal_eval() for simple expressions
def safe_eval_literal(user_input):
    """Safely evaluate literals (strings, numbers, lists, dicts, etc.)"""
    try:
        return ast.literal_eval(user_input)
    except (ValueError, SyntaxError) as e:
        raise ValueError(f"Invalid literal: {e}")

# Option 2: Implement a safe expression evaluator
SAFE_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}

def safe_math_eval(expression):
    """Safely evaluate mathematical expressions"""
    tree = ast.parse(expression, mode='eval')

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        elif isinstance(node, ast.Num):
            return node.n
        elif isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type not in SAFE_OPERATORS:
                raise ValueError(f"Unsupported operator: {op_type}")
            return SAFE_OPERATORS[op_type](_eval(node.left), _eval(node.right))
        else:
            raise ValueError(f"Unsupported expression type: {type(node)}")

    return _eval(tree)

# Option 3: Use allowlist approach
ALLOWED_FUNCTIONS = {'len', 'sum', 'min', 'max'}

def restricted_eval(expression, allowed_vars):
    """Evaluate with restricted builtins"""
    safe_builtins = {name: getattr(__builtins__, name)
                     for name in ALLOWED_FUNCTIONS}
    return eval(expression, {"__builtins__": safe_builtins}, allowed_vars)`,
        requiredDependencies: [],
        frameworks: ['Python stdlib'],
        explanation: [
          '✅ Use ast.literal_eval() for parsing literal expressions',
          '✅ Implement custom safe evaluator for math expressions',
          '✅ Use allowlist approach if dynamic execution is required',
          '❌ Never use eval() or exec() with user input',
          '⚠️ eval() can execute ANY Python code',
          '📚 See: https://docs.python.org/3/library/ast.html#ast.literal_eval',
        ],
      }
    }

    if (detectedLanguage === 'javascript' || detectedLanguage === 'typescript') {
      return {
        detectedLanguage,
        confidence: 0.95,
        vulnerablePattern: 'eval() with user input allows arbitrary code execution',
        securePattern: 'Avoid eval(); use JSON.parse() for data or implement safe parsing',
        vulnerableCode: `// VULNERABLE: eval() with user input
function calculate(userExpression) {
    return eval(userExpression);  // Arbitrary code execution!
}`,
        secureCode: `// SECURE: Use JSON.parse() or safe alternatives
// Option 1: Use JSON.parse() for data
function parseUserData(userInput) {
    try {
        return JSON.parse(userInput);
    } catch (e) {
        throw new Error('Invalid JSON');
    }
}

// Option 2: Use a safe math expression parser
const mathjs = require('mathjs');
function safeMathEval(expression) {
    // mathjs provides a sandboxed math evaluator
    return mathjs.evaluate(expression);
}

// Option 3: Use Function constructor with strict sandbox (still risky)
function strictEval(code, allowedVars) {
    'use strict';
    const keys = Object.keys(allowedVars);
    const values = Object.values(allowedVars);
    const fn = new Function(...keys, \`return (\${code})\`);
    return fn(...values);
}`,
        requiredDependencies: ['mathjs (optional)'],
        frameworks: ['Node.js'],
        explanation: [
          '✅ Use JSON.parse() for parsing JSON data',
          '✅ Use math.js for safe mathematical expression evaluation',
          '❌ Never use eval() with user input',
          '❌ Avoid new Function() with user input',
          '⚠️ eval() can execute ANY JavaScript code',
        ],
      }
    }
  }

  // Command Injection fixes
  if (vulnerabilityType.includes('command_injection') || vulnerabilityType.includes('command injection') || vulnerabilityType.includes('os_command')) {
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage: 'python',
        confidence: 0.95,
        vulnerablePattern: 'shell=True or os.system/os.popen with user input',
        securePattern: 'Use subprocess with list arguments and shell=False',
        vulnerableCode: `# VULNERABLE: Command injection via shell=True or os.system
import subprocess
import os

def run_command(user_input):
    # All of these are vulnerable:
    os.system(f"ping {user_input}")
    os.popen(f"ls {user_input}")
    subprocess.run(f"echo {user_input}", shell=True)
    subprocess.Popen(user_input, shell=True)`,
        secureCode: `# SECURE: Use subprocess with list arguments
import subprocess
import shlex

def run_ping(host):
    # Option 1: Use list of arguments (recommended)
    # No shell interpretation - each item is a separate argument
    result = subprocess.run(
        ['ping', '-c', '4', host],
        capture_output=True,
        text=True,
        timeout=30
    )
    return result.stdout

def run_command_safe(command, args):
    # Option 2: Validate input against allowlist
    ALLOWED_COMMANDS = {'ping', 'ls', 'whoami'}
    if command not in ALLOWED_COMMANDS:
        raise ValueError(f"Command not allowed: {command}")

    # Sanitize arguments
    safe_args = [shlex.quote(arg) for arg in args]

    result = subprocess.run(
        [command] + safe_args,
        capture_output=True,
        text=True,
        shell=False  # Explicitly disable shell
    )
    return result.stdout

# Option 3: Use pathlib for file operations instead of shell commands
from pathlib import Path

def list_directory(directory):
    path = Path(directory).resolve()
    # Validate path is within allowed directory
    if not str(path).startswith('/allowed/path'):
        raise ValueError("Access denied")
    return list(path.iterdir())`,
        requiredDependencies: [],
        frameworks: ['Python stdlib'],
        explanation: [
          '✅ Use subprocess.run() with list of arguments',
          '✅ Never use shell=True with user input',
          '✅ Validate commands against an allowlist',
          '✅ Use shlex.quote() if shell is absolutely required',
          '❌ Never use os.system() or os.popen() with user input',
          '⚠️ Shell injection can lead to full system compromise',
        ],
      }
    }
  }

  // Weak Cryptography fixes
  if (vulnerabilityType.includes('weak_crypto') || vulnerabilityType.includes('cryptograph')) {
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage: 'python',
        confidence: 0.9,
        vulnerablePattern: 'Weak hash algorithms (MD5, SHA1) or insecure random',
        securePattern: 'Use SHA-256+ for hashing, secrets module for random',
        vulnerableCode: `# VULNERABLE: Weak cryptography
import hashlib
import random

# Weak hash algorithms
password_hash = hashlib.md5(password.encode()).hexdigest()
token_hash = hashlib.sha1(token.encode()).hexdigest()

# Insecure random for security purposes
session_token = ''.join(random.choice('0123456789abcdef') for _ in range(32))`,
        secureCode: `# SECURE: Use strong cryptography
import hashlib
import secrets
import bcrypt  # or argon2-cffi

# Option 1: SHA-256 for general hashing
def hash_data(data):
    return hashlib.sha256(data.encode()).hexdigest()

# Option 2: bcrypt for password hashing (recommended)
def hash_password(password):
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode(), salt)

def verify_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed)

# Option 3: Argon2 for password hashing (most secure)
from argon2 import PasswordHasher
ph = PasswordHasher()

def hash_password_argon2(password):
    return ph.hash(password)

def verify_password_argon2(password, hashed):
    try:
        ph.verify(hashed, password)
        return True
    except:
        return False

# Secure random for tokens
def generate_token():
    return secrets.token_hex(32)  # 64-character hex string

def generate_url_safe_token():
    return secrets.token_urlsafe(32)  # URL-safe base64 string`,
        requiredDependencies: ['bcrypt', 'argon2-cffi (optional)'],
        frameworks: ['Python stdlib', 'bcrypt', 'argon2'],
        explanation: [
          '✅ Use SHA-256 or SHA-3 for general hashing',
          '✅ Use bcrypt or Argon2 for password hashing',
          '✅ Use secrets module for cryptographic random values',
          '❌ Never use MD5 or SHA-1 for security purposes',
          '❌ Never use random module for security tokens',
          '⚠️ MD5 and SHA-1 are vulnerable to collision attacks',
        ],
      }
    }
  }

  // Path Traversal fixes for Python
  if (vulnerabilityType.includes('path_traversal') || vulnerabilityType.includes('path traversal')) {
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage: 'python',
        confidence: 0.9,
        vulnerablePattern: 'Direct concatenation of user input in file paths',
        securePattern: 'Use pathlib with path validation',
        vulnerableCode: `# VULNERABLE: Path traversal
import os

def read_file(filename):
    # Attacker can use "../../../etc/passwd"
    path = f"/uploads/{filename}"
    with open(path, 'r') as f:
        return f.read()`,
        secureCode: `# SECURE: Validate and sanitize paths
from pathlib import Path

UPLOAD_DIR = Path('/uploads').resolve()

def read_file_safe(filename):
    # Remove any path components from filename
    safe_filename = Path(filename).name  # Gets only the filename part

    # Construct full path
    full_path = (UPLOAD_DIR / safe_filename).resolve()

    # Verify the resolved path is within the upload directory
    if not str(full_path).startswith(str(UPLOAD_DIR)):
        raise ValueError("Access denied: path traversal detected")

    # Check file exists and is a file (not directory)
    if not full_path.is_file():
        raise FileNotFoundError("File not found")

    with open(full_path, 'r') as f:
        return f.read()`,
        requiredDependencies: [],
        frameworks: ['Python stdlib (pathlib)'],
        explanation: [
          '✅ Use pathlib.Path for all path operations',
          '✅ Use .name to extract just the filename',
          '✅ Use .resolve() to get absolute path and verify it\'s within allowed directory',
          '❌ Never concatenate user input directly into paths',
          '⚠️ Always validate resolved path is within allowed directory',
        ],
      }
    }
  }

  // XSS fixes for Python
  if (vulnerabilityType.includes('xss') || vulnerabilityType.includes('cross-site')) {
    if (detectedLanguage === 'python') {
      return {
        detectedLanguage: 'python',
        confidence: 0.9,
        vulnerablePattern: 'User input rendered without escaping in HTML',
        securePattern: 'Use template auto-escaping or html.escape()',
        vulnerableCode: `# VULNERABLE: XSS via unescaped user input
from flask import Flask, request

@app.route('/search')
def search():
    query = request.args.get('q', '')
    return f"<h1>Search results for: {query}</h1>"  # XSS!`,
        secureCode: `# SECURE: Use template auto-escaping or explicit escaping
from flask import Flask, request, render_template
import html

# Option 1: Use Jinja2 templates (auto-escaping enabled by default)
@app.route('/search')
def search():
    query = request.args.get('q', '')
    return render_template('search.html', query=query)
    # In template: <h1>Search results for: {{ query }}</h1>

# Option 2: Explicit escaping with html.escape()
@app.route('/search_inline')
def search_inline():
    query = request.args.get('q', '')
    safe_query = html.escape(query)
    return f"<h1>Search results for: {safe_query}</h1>"

# Option 3: Use markupsafe for more control
from markupsafe import escape, Markup

@app.route('/search_markup')
def search_markup():
    query = request.args.get('q', '')
    return Markup('<h1>Search results for: {}</h1>').format(escape(query))`,
        requiredDependencies: ['flask', 'markupsafe'],
        frameworks: ['Flask', 'Jinja2'],
        explanation: [
          '✅ Use Jinja2 templates with auto-escaping (default in Flask)',
          '✅ Use html.escape() for explicit escaping',
          '✅ Use markupsafe for advanced HTML handling',
          '❌ Never use f-strings or .format() for HTML with user input',
          '⚠️ Mark safe HTML explicitly with Markup()',
        ],
      }
    }
  }

  // Fallback for unknown combinations
  return {
    detectedLanguage: detectedLanguage || 'unknown',
    confidence: detectedLanguage && detectedLanguage !== 'unknown' ? 0.5 : 0.3,
    vulnerablePattern: 'Potentially vulnerable code pattern detected',
    securePattern: 'Use framework-specific security best practices',
    vulnerableCode: code,
    secureCode: '// Please consult language-specific security documentation',
    explanation: [
      detectedLanguage && detectedLanguage !== 'unknown'
        ? `Language detected: ${detectedLanguage}`
        : 'Unable to detect programming language',
      'General recommendation: Use framework security features',
      'Validate all user input',
      'Use parameterized queries/prepared statements',
      'Follow OWASP guidelines for your language',
    ],
  }
}

/**
 * Calculate confidence score based on multiple factors
 */
export function calculateConfidence(factors: ConfidenceFactors): number {
  const weights = {
    patternMatch: 0.4, // Pattern matching is important but not everything
    contextualEvidence: 0.3, // Supporting evidence increases confidence
    falsePositiveHistory: 0.2, // Historical accuracy matters
    codeComplexity: 0.1, // Complexity can reduce confidence
  }

  const score =
    factors.patternMatch * weights.patternMatch +
    factors.contextualEvidence * weights.contextualEvidence +
    factors.falsePositiveHistory * weights.falsePositiveHistory +
    factors.codeComplexity * weights.codeComplexity

  return Math.max(0, Math.min(1, score))
}

/**
 * Intelligent Deduplication Engine
 *
 * Groups findings by: line number + vulnerability type (not just category)
 * This prevents the same SQL injection from appearing 20+ times
 */
export class IntelligentDeduplicator {
  /**
   * Deduplicate findings with smart grouping and context-aware false positive elimination
   */
  deduplicate(findings: EnhancedSecurityIssue[], sourceCode: string, filename?: string): UniqueVulnerability[] {
    // Step 0: Apply context-aware filtering to eliminate false positives
    const contextualResult = contextAwareAnalyzer.analyzeWithContext(
      sourceCode,
      findings,
      filename
    )

    // Use only real issues (false positives filtered out)
    const realFindings = contextualResult.realIssues

    // Log framework context for debugging
    console.log(`[Enhanced Analysis V2] Framework: ${contextualResult.frameworkContext.framework} (${contextualResult.confidence}% confidence)`)
    console.log(`[Enhanced Analysis V2] Real issues: ${realFindings.length}, False positives eliminated: ${contextualResult.falsePositives.length}`)

    // Step 1: Detect language once for all fixes
    const languageDetection = detectLanguage(sourceCode, filename)

    // Step 2: Group by line + vulnerability type
    const groupingKey = (finding: EnhancedSecurityIssue) => {
      // Try multiple sources for line number
      let line = finding.line

      // If no line, try to extract from other fields
      if (!line || line === 0) {
        // Try to find line from location property
        if ((finding as any).location?.line) {
          line = (finding as any).location.line
        }
        // Try to extract line from message/description (e.g., "Line 42: ...")
        else if (finding.description) {
          const lineMatch = finding.description.match(/[Ll]ine\s*[:=]?\s*(\d+)/)
          if (lineMatch) {
            line = parseInt(lineMatch[1])
          }
        }
        // Try snippet metadata
        else if ((finding as any).snippet?.line) {
          line = (finding as any).snippet.line
        }
      }

      // Use -1 for truly unknown lines (will be displayed as "Unknown")
      if (!line || line === 0 || isNaN(line)) {
        line = -1
      }

      const vulnType = this.normalizeVulnerabilityType(finding)
      return `${line}:${vulnType}`
    }

    const grouped = new Map<string, EnhancedSecurityIssue[]>()

    // Use realFindings (filtered for false positives) instead of original findings
    for (const finding of realFindings) {
      const key = groupingKey(finding)
      if (!grouped.has(key)) {
        grouped.set(key, [])
      }
      grouped.get(key)!.push(finding)
    }

    // Step 3: Create unique vulnerabilities from groups
    const uniqueVulnerabilities: UniqueVulnerability[] = []

    for (const [key, groupedFindings] of grouped.entries()) {
      const primary = groupedFindings[0]
      const [lineStr, vulnType] = key.split(':')
      const line = parseInt(lineStr)

      // Extract secondary categories (architectural, performance, etc.)
      const secondaryCategories = this.extractSecondaryCategories(groupedFindings)

      // Calculate confidence
      const confidenceFactors = this.calculateConfidenceFactors(groupedFindings, sourceCode)
      const confidence = calculateConfidence(confidenceFactors)

      // Generate language-specific fix
      const codeSnippet = this.extractCodeSnippet(sourceCode, line)
      const fix = generateLanguageSpecificFix(
        vulnType,
        codeSnippet,
        languageDetection.language
      )

      // Gather evidence
      const evidence = this.extractEvidence(groupedFindings)

      uniqueVulnerabilities.push({
        id: `unique-${line}-${vulnType}`,
        primaryCategory: vulnType,
        secondaryCategories,
        severity: this.determineSeverity(groupedFindings),
        confidence,
        confidenceFactors,

        lines: [line],
        locations: [{
          line,
          column: primary.column,
          snippet: codeSnippet,
        }],

        cweId: this.extractCweId(groupedFindings, vulnType, primary.cweId),
        owaspCategory: this.extractOwaspCategory(groupedFindings, vulnType),

        title: this.generateTitle(vulnType, groupedFindings),
        description: this.generateDescription(vulnType, groupedFindings, secondaryCategories),
        evidence,

        impacts: this.categorizeImpacts(groupedFindings, secondaryCategories),

        fix,

        uniqueInstances: 1,
        consolidatedFrom: groupedFindings.map((_f, i) => `finding-${i}`),
      })
    }

    return uniqueVulnerabilities
  }

  /**
   * Normalize vulnerability type for grouping
   */
  private normalizeVulnerabilityType(finding: EnhancedSecurityIssue): string {
    const category = (finding.type || '').toLowerCase()
    const desc = (finding.description || '').toLowerCase()
    // CRITICAL FIX: codeSnippet might be an object or non-string at runtime
    // Ensure we always get a string before calling toLowerCase()
    const rawSnippet = finding.codeSnippet
    const code = (typeof rawSnippet === 'string' ? rawSnippet : String(rawSnippet || '')).toLowerCase()

    // Code Injection (eval, exec) - Check FIRST before generic injection
    if (
      desc.includes('eval(') || desc.includes('exec(') ||
      desc.includes('eval()') || desc.includes('exec()') ||
      desc.includes('code injection') ||
      code.includes('eval(') || code.includes('exec(') ||
      category.includes('code_injection') || category.includes('arbitrary_code')
    ) {
      return 'code_injection'
    }

    // Insecure Deserialization (pickle, yaml.load, marshal)
    if (
      desc.includes('deserialization') || desc.includes('yaml.load') ||
      desc.includes('pickle') || desc.includes('marshal') ||
      category.includes('deserialization') ||
      code.includes('yaml.load') || code.includes('pickle.loads')
    ) {
      return 'insecure_deserialization'
    }

    // SQL Injection - Be specific to avoid false positives
    if (
      (category.includes('sql') && category.includes('injection')) ||
      desc.includes('sql injection') ||
      (desc.includes('cursor.execute') && (desc.includes('f-string') || desc.includes('format') || desc.includes('concatenat')))
    ) {
      return 'sql_injection'
    }

    // Command Injection
    if (
      desc.includes('command injection') || desc.includes('os command') ||
      desc.includes('shell=true') || desc.includes('subprocess') ||
      desc.includes('os.system') || desc.includes('os.popen') ||
      category.includes('command_injection') || category.includes('os_command')
    ) {
      return 'command_injection'
    }

    // XSS
    if (category.includes('xss') || desc.includes('cross-site scripting') || desc.includes('xss')) {
      return 'xss'
    }

    // Path Traversal
    if (category.includes('path') || category.includes('traversal') || desc.includes('path traversal') || desc.includes('directory traversal')) {
      return 'path_traversal'
    }

    // IDOR
    if (desc.includes('idor') || desc.includes('insecure direct object')) {
      return 'idor'
    }

    // Weak Cryptography
    if (
      desc.includes('weak crypto') || desc.includes('md5') || desc.includes('sha1') ||
      desc.includes('weak hash') || desc.includes('insecure random') ||
      category.includes('weak_crypto') || category.includes('cryptographic')
    ) {
      return 'weak_cryptography'
    }

    // Hardcoded Secrets
    if (
      desc.includes('hardcoded') || desc.includes('password') || desc.includes('secret') ||
      desc.includes('api_key') || desc.includes('api key') ||
      category.includes('hardcoded') || category.includes('secret')
    ) {
      return 'hardcoded_secrets'
    }

    // Information Disclosure
    if (
      desc.includes('information disclosure') || desc.includes('sensitive data') ||
      desc.includes('stack trace') || desc.includes('debug') ||
      category.includes('information_disclosure')
    ) {
      return 'information_disclosure'
    }

    // SSRF
    if (desc.includes('ssrf') || desc.includes('server-side request forgery') || category.includes('ssrf')) {
      return 'ssrf'
    }

    // CSRF
    if (desc.includes('csrf') || desc.includes('cross-site request forgery') || category.includes('csrf')) {
      return 'csrf'
    }

    // Missing Authentication
    if (desc.includes('missing auth') || desc.includes('no authentication') || category.includes('authentication')) {
      return 'missing_authentication'
    }

    // Default: use category as-is, but clean it up
    return category.replace(/\s+/g, '_').replace(/[^a-z0-9_]/g, '') || 'security_vulnerability'
  }

  /**
   * Extract secondary categories (architectural, performance, business logic)
   */
  private extractSecondaryCategories(findings: EnhancedSecurityIssue[]): string[] {
    const categories = new Set<string>()

    for (const finding of findings) {
      const cat = (finding.type || '').toLowerCase()
      const desc = (finding.description || '').toLowerCase()

      if (cat.includes('architecture') || desc.includes('single responsibility') || desc.includes('coupling')) {
        categories.add('architectural')
      }

      if (cat.includes('performance') || desc.includes('query plan') || desc.includes('caching')) {
        categories.add('performance')
      }

      if (cat.includes('business') || desc.includes('access control') || desc.includes('authorization')) {
        categories.add('business_logic')
      }

      if (cat.includes('best practice') || desc.includes('code quality')) {
        categories.add('best_practices')
      }
    }

    return Array.from(categories)
  }

  /**
   * Calculate confidence factors based on multiple indicators
   */
  private calculateConfidenceFactors(findings: EnhancedSecurityIssue[], code: string): ConfidenceFactors {
    const primary = findings[0]
    const desc = (primary?.description || '').toLowerCase()
    const vulnType = (primary?.type || '').toLowerCase()

    // Pattern match confidence: Start with base and add for specific patterns
    let patternMatch = 0.5 // Base confidence for any detection

    // High-confidence vulnerability patterns (well-known, easily verified)
    const highConfidencePatterns = [
      { pattern: /yaml\.load\s*\(/, boost: 0.4 },      // Insecure YAML
      { pattern: /pickle\.loads?\s*\(/, boost: 0.4 },  // Insecure pickle
      { pattern: /eval\s*\(/, boost: 0.4 },            // Dangerous eval
      { pattern: /exec\s*\(/, boost: 0.4 },            // Dangerous exec
      { pattern: /shell\s*=\s*True/, boost: 0.4 },     // Command injection
      { pattern: /os\.system\s*\(/, boost: 0.4 },      // Command injection
      { pattern: /os\.popen\s*\(/, boost: 0.4 },       // Command injection
      { pattern: /cursor\.execute\s*\([^,)]*(\+|%)/, boost: 0.35 }, // SQL injection with concat
      { pattern: /cursor\.execute\s*\(f['""]/, boost: 0.4 }, // SQL injection with f-string
      { pattern: /hashlib\.(md5|sha1)\s*\(/, boost: 0.35 }, // Weak crypto
      { pattern: /random\.(random|randint)\s*\(/, boost: 0.3 }, // Insecure random
      { pattern: /subprocess\.(run|call|Popen).*shell\s*=\s*True/, boost: 0.4 }, // Command injection
    ]

    for (const { pattern, boost } of highConfidencePatterns) {
      if (pattern.test(code)) {
        patternMatch = Math.min(patternMatch + boost, 1.0)
        break // Only count strongest match
      }
    }

    // Increase confidence if multiple analysis types agree
    const uniqueTypes = new Set(findings.map(f => f.type || 'unknown')).size
    if (uniqueTypes > 1) {
      patternMatch = Math.min(patternMatch + 0.15, 1.0)
    }

    // Contextual evidence: Look for supporting patterns
    let contextualEvidence = 0.3 // Base context score

    // User input indicators (increases risk)
    const hasUserInput = /req\.|request\.|params\.|query\.|body\.|input\(/i.test(code) ||
                         /\.args\.get|\.form\.get|\.get\(/i.test(code) ||
                         /sys\.argv|argparse|click\./i.test(code)
    if (hasUserInput) contextualEvidence += 0.25

    // String manipulation indicators (increases SQL/injection risk)
    const hasStringManip = /['"]\s*\+/.test(code) || /\$\{/.test(code) ||
                           /\.format\s*\(/.test(code) || /f['""]/.test(code) ||
                           /%\s*[('"]/.test(code)
    if (hasStringManip) contextualEvidence += 0.2

    // Network/file operations (increases impact)
    const hasSensitiveOp = /open\s*\(|read\(|write\(|send\(|socket|http|urlopen/i.test(code)
    if (hasSensitiveOp) contextualEvidence += 0.15

    // Cap contextual evidence
    contextualEvidence = Math.min(contextualEvidence, 1.0)

    // False positive history: based on vulnerability type specificity
    let falsePositiveHistory = 0.7 // Default

    // High-accuracy patterns (low false positive rate)
    const highAccuracyTypes = [
      'insecure_deserialization', 'code_injection', 'command_injection',
      'sql_injection', 'weak_cryptography', 'hardcoded_secrets'
    ]
    const lowAccuracyTypes = ['security_vulnerability', 'information_disclosure']

    const normalizedType = vulnType.replace(/\s+/g, '_').replace(/[^a-z0-9_]/g, '')
    if (highAccuracyTypes.some(t => normalizedType.includes(t) || desc.includes(t.replace(/_/g, ' ')))) {
      falsePositiveHistory = 0.9
    } else if (lowAccuracyTypes.some(t => normalizedType.includes(t))) {
      falsePositiveHistory = 0.6
    }

    // Code complexity: simpler = higher confidence, but penalize very short snippets
    const lineCount = code.split('\n').length
    let codeComplexity: number
    if (lineCount < 3) {
      codeComplexity = 0.6 // Too short might lack context
    } else if (lineCount < 20) {
      codeComplexity = 0.9 // Good size
    } else if (lineCount < 100) {
      codeComplexity = 0.75 // Medium
    } else {
      codeComplexity = 0.6 // Large code might have false positives
    }

    return {
      patternMatch,
      contextualEvidence,
      falsePositiveHistory,
      codeComplexity,
    }
  }

  /**
   * Extract code snippet around line
   */
  private extractCodeSnippet(code: string, line: number, contextLines: number = 2): string {
    const lines = code.split('\n')
    const start = Math.max(0, line - contextLines - 1)
    const end = Math.min(lines.length, line + contextLines)

    return lines.slice(start, end).join('\n')
  }

  /**
   * Extract specific evidence patterns
   */
  private extractEvidence(findings: EnhancedSecurityIssue[]): string[] {
    const evidence: string[] = []
    const seen = new Set<string>()

    for (const finding of findings) {
      // Extract pattern evidence from descriptions
      const desc = finding.description || ''

      // Look for quoted code patterns
      const quotedPattern = desc.match(/['"](.*?)['"]/g)
      if (quotedPattern) {
        for (const pattern of quotedPattern) {
          if (!seen.has(pattern) && pattern.length > 5 && pattern.length < 100) {
            evidence.push(`Pattern detected: ${pattern}`)
            seen.add(pattern)
          }
        }
      }

      // Extract specific vulnerability indicators
      if (desc.includes('concatenation')) {
        evidence.push('String concatenation in security-sensitive context')
      }
      if (desc.includes('PreparedStatement') && desc.includes('incorrect')) {
        evidence.push('PreparedStatement used incorrectly with concatenated query')
      }
    }

    return evidence.slice(0, 5) // Limit to top 5 pieces of evidence
  }

  /**
   * Determine severity (take highest from group)
   */
  private determineSeverity(findings: EnhancedSecurityIssue[]): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
    const severities = findings.map(f => (f.severity || 'LOW').toUpperCase())

    if (severities.includes('CRITICAL')) return 'CRITICAL'
    if (severities.includes('HIGH')) return 'HIGH'
    if (severities.includes('MEDIUM')) return 'MEDIUM'
    return 'LOW'
  }

  /**
   * Extract OWASP category based on vulnerability type
   * Uses OWASP Top 10 2021 mappings
   */
  private extractOwaspCategory(findings: EnhancedSecurityIssue[], vulnType?: string): string {
    // OWASP Top 10 2021 mapping based on vulnerability type
    const OWASP_MAPPINGS: Record<string, string> = {
      // A01:2021 - Broken Access Control
      'idor': 'A01:2021 - Broken Access Control',
      'path_traversal': 'A01:2021 - Broken Access Control',
      'missing_authentication': 'A01:2021 - Broken Access Control',
      'privilege_escalation': 'A01:2021 - Broken Access Control',

      // A02:2021 - Cryptographic Failures
      'weak_cryptography': 'A02:2021 - Cryptographic Failures',
      'hardcoded_secrets': 'A02:2021 - Cryptographic Failures',
      'insecure_transmission': 'A02:2021 - Cryptographic Failures',
      'weak_encryption': 'A02:2021 - Cryptographic Failures',

      // A03:2021 - Injection
      'sql_injection': 'A03:2021 - Injection',
      'command_injection': 'A03:2021 - Injection',
      'code_injection': 'A03:2021 - Injection',
      'xss': 'A03:2021 - Injection',
      'ldap_injection': 'A03:2021 - Injection',
      'xpath_injection': 'A03:2021 - Injection',
      'header_injection': 'A03:2021 - Injection',
      'template_injection': 'A03:2021 - Injection',

      // A04:2021 - Insecure Design
      'insecure_design': 'A04:2021 - Insecure Design',
      'business_logic': 'A04:2021 - Insecure Design',

      // A05:2021 - Security Misconfiguration
      'security_misconfiguration': 'A05:2021 - Security Misconfiguration',
      'debug_enabled': 'A05:2021 - Security Misconfiguration',
      'default_credentials': 'A05:2021 - Security Misconfiguration',

      // A06:2021 - Vulnerable and Outdated Components
      'vulnerable_dependency': 'A06:2021 - Vulnerable and Outdated Components',
      'outdated_library': 'A06:2021 - Vulnerable and Outdated Components',

      // A07:2021 - Identification and Authentication Failures
      'authentication_failure': 'A07:2021 - Identification and Authentication Failures',
      'session_fixation': 'A07:2021 - Identification and Authentication Failures',
      'weak_password': 'A07:2021 - Identification and Authentication Failures',

      // A08:2021 - Software and Data Integrity Failures
      'insecure_deserialization': 'A08:2021 - Software and Data Integrity Failures',
      'unsafe_yaml': 'A08:2021 - Software and Data Integrity Failures',
      'unsafe_pickle': 'A08:2021 - Software and Data Integrity Failures',
      'ci_cd_vulnerability': 'A08:2021 - Software and Data Integrity Failures',

      // A09:2021 - Security Logging and Monitoring Failures
      'logging_failure': 'A09:2021 - Security Logging and Monitoring Failures',
      'insufficient_logging': 'A09:2021 - Security Logging and Monitoring Failures',

      // A10:2021 - Server-Side Request Forgery
      'ssrf': 'A10:2021 - Server-Side Request Forgery',

      // Additional common types
      'csrf': 'A01:2021 - Broken Access Control',
      'information_disclosure': 'A02:2021 - Cryptographic Failures',
      'security_vulnerability': 'A03:2021 - Injection',
    }

    // First try to use the passed vulnerability type
    if (vulnType && OWASP_MAPPINGS[vulnType]) {
      return OWASP_MAPPINGS[vulnType]
    }

    // Try to extract from findings
    for (const finding of findings) {
      const desc = (finding.description || '').toLowerCase()
      const type = (finding.type || '').toLowerCase()

      // Check if description already contains OWASP reference
      const owaspMatch = desc.match(/A\d+:202\d\s*-\s*[^.]+/i)
      if (owaspMatch) {
        return owaspMatch[0]
      }

      // Try to infer from finding type
      const normalizedType = type.replace(/\s+/g, '_').replace(/[^a-z0-9_]/g, '')
      if (OWASP_MAPPINGS[normalizedType]) {
        return OWASP_MAPPINGS[normalizedType]
      }

      // Try to infer from description keywords
      if (desc.includes('sql injection')) return OWASP_MAPPINGS['sql_injection']
      if (desc.includes('xss') || desc.includes('cross-site scripting')) return OWASP_MAPPINGS['xss']
      if (desc.includes('command injection')) return OWASP_MAPPINGS['command_injection']
      if (desc.includes('deserialization') || desc.includes('yaml.load') || desc.includes('pickle')) return OWASP_MAPPINGS['insecure_deserialization']
      if (desc.includes('path traversal') || desc.includes('directory traversal')) return OWASP_MAPPINGS['path_traversal']
      if (desc.includes('eval(') || desc.includes('exec(') || desc.includes('code injection')) return OWASP_MAPPINGS['code_injection']
      if (desc.includes('ssrf') || desc.includes('server-side request')) return OWASP_MAPPINGS['ssrf']
      if (desc.includes('csrf') || desc.includes('cross-site request')) return OWASP_MAPPINGS['csrf']
      if (desc.includes('weak crypto') || desc.includes('md5') || desc.includes('sha1')) return OWASP_MAPPINGS['weak_cryptography']
      if (desc.includes('hardcoded') || desc.includes('password') || desc.includes('secret')) return OWASP_MAPPINGS['hardcoded_secrets']
      if (desc.includes('idor') || desc.includes('direct object')) return OWASP_MAPPINGS['idor']
    }

    return 'A03:2021 - Injection' // Default to most common category
  }

  /**
   * Extract CWE ID based on vulnerability type
   * Uses CWE mapping for common vulnerability types
   */
  private extractCweId(findings: EnhancedSecurityIssue[], vulnType: string, existingCweId?: string): string | undefined {
    // If we already have a valid CWE ID, use it
    if (existingCweId && existingCweId.match(/^CWE-\d+$/)) {
      return existingCweId
    }

    // CWE mapping based on vulnerability type
    const CWE_MAPPINGS: Record<string, string> = {
      // Injection vulnerabilities
      'sql_injection': 'CWE-89',        // SQL Injection
      'command_injection': 'CWE-78',    // OS Command Injection
      'code_injection': 'CWE-94',       // Code Injection
      'xss': 'CWE-79',                  // Cross-site Scripting
      'ldap_injection': 'CWE-90',       // LDAP Injection
      'xpath_injection': 'CWE-91',      // XPath Injection
      'header_injection': 'CWE-113',    // HTTP Response Splitting
      'template_injection': 'CWE-94',   // Server-Side Template Injection

      // Data handling
      'insecure_deserialization': 'CWE-502', // Deserialization of Untrusted Data
      'path_traversal': 'CWE-22',       // Path Traversal
      'idor': 'CWE-639',                // Authorization Bypass

      // Cryptography
      'weak_cryptography': 'CWE-327',   // Use of Broken Crypto Algorithm
      'hardcoded_secrets': 'CWE-798',   // Hardcoded Credentials
      'insecure_random': 'CWE-330',     // Use of Insufficiently Random Values
      'weak_hash': 'CWE-328',           // Reversible One-Way Hash

      // Authentication/Authorization
      'missing_authentication': 'CWE-306', // Missing Authentication
      'csrf': 'CWE-352',                // Cross-Site Request Forgery
      'session_fixation': 'CWE-384',    // Session Fixation

      // Information Disclosure
      'information_disclosure': 'CWE-200', // Exposure of Sensitive Information
      'error_disclosure': 'CWE-209',    // Error Message Information Leak

      // Other
      'ssrf': 'CWE-918',                // Server-Side Request Forgery
      'xxe': 'CWE-611',                 // XML External Entity
      'open_redirect': 'CWE-601',       // URL Redirection
      'race_condition': 'CWE-362',      // Race Condition
    }

    // First try to use the vulnerability type mapping
    if (vulnType && CWE_MAPPINGS[vulnType]) {
      return CWE_MAPPINGS[vulnType]
    }

    // Try to extract from findings' descriptions
    for (const finding of findings) {
      const desc = (finding.description || '').toLowerCase()
      const type = (finding.type || '').toLowerCase()

      // Try to extract CWE from description
      const cweMatch = desc.match(/CWE-(\d+)/i) || type.match(/CWE-(\d+)/i)
      if (cweMatch) {
        return `CWE-${cweMatch[1]}`
      }

      // Try to infer from description keywords
      if (desc.includes('sql injection')) return CWE_MAPPINGS['sql_injection']
      if (desc.includes('command injection') || desc.includes('os.system') || desc.includes('subprocess')) return CWE_MAPPINGS['command_injection']
      if (desc.includes('xss') || desc.includes('cross-site scripting')) return CWE_MAPPINGS['xss']
      if (desc.includes('deserialization') || desc.includes('pickle') || desc.includes('yaml.load')) return CWE_MAPPINGS['insecure_deserialization']
      if (desc.includes('eval(') || desc.includes('exec(') || desc.includes('code injection')) return CWE_MAPPINGS['code_injection']
      if (desc.includes('path traversal') || desc.includes('directory traversal')) return CWE_MAPPINGS['path_traversal']
      if (desc.includes('ssrf') || desc.includes('server-side request')) return CWE_MAPPINGS['ssrf']
      if (desc.includes('weak crypto') || desc.includes('md5') || desc.includes('sha1')) return CWE_MAPPINGS['weak_cryptography']
      if (desc.includes('hardcoded') || desc.includes('password') || desc.includes('api_key')) return CWE_MAPPINGS['hardcoded_secrets']
    }

    // Return undefined if no mapping found
    return undefined
  }

  /**
   * Generate clear title
   */
  private generateTitle(vulnType: string, findings: EnhancedSecurityIssue[]): string {
    const typeNames: Record<string, string> = {
      sql_injection: 'SQL Injection',
      xss: 'Cross-Site Scripting (XSS)',
      command_injection: 'Command Injection',
      path_traversal: 'Path Traversal',
      idor: 'Insecure Direct Object Reference (IDOR)',
      code_injection: 'Code Injection',
      insecure_deserialization: 'Insecure Deserialization',
      weak_cryptography: 'Weak Cryptographic Algorithm',
      hardcoded_secrets: 'Hardcoded Secrets/Credentials',
      information_disclosure: 'Information Disclosure',
      ssrf: 'Server-Side Request Forgery (SSRF)',
      csrf: 'Cross-Site Request Forgery (CSRF)',
      missing_authentication: 'Missing Authentication',
      security_vulnerability: 'Security Vulnerability',
    }

    // Try to get a more specific title from the findings
    const primary = findings[0]
    if (primary?.description) {
      const desc = primary.description.toLowerCase()
      // Add specificity based on description
      if (vulnType === 'insecure_deserialization') {
        if (desc.includes('yaml')) return 'Insecure YAML Deserialization'
        if (desc.includes('pickle')) return 'Insecure Pickle Deserialization'
      }
      if (vulnType === 'code_injection') {
        if (desc.includes('eval')) return 'Arbitrary Code Execution via eval()'
        if (desc.includes('exec')) return 'Arbitrary Code Execution via exec()'
      }
      if (vulnType === 'weak_cryptography') {
        if (desc.includes('md5')) return 'Weak Hash Algorithm (MD5)'
        if (desc.includes('sha1')) return 'Weak Hash Algorithm (SHA-1)'
        if (desc.includes('encryption key') || desc.includes('short')) return 'Weak Encryption Key'
      }
    }

    return typeNames[vulnType] || 'Security Vulnerability'
  }

  /**
   * Generate comprehensive description
   */
  private generateDescription(
    _vulnType: string,
    findings: EnhancedSecurityIssue[],
    secondaryCategories: string[]
  ): string {
    const primary = findings[0]
    let desc = primary.description || 'Security vulnerability detected'

    // Add context about related issues
    if (secondaryCategories.length > 0) {
      desc += `\n\nRelated concerns: ${secondaryCategories.join(', ')}`
    }

    return desc
  }

  /**
   * Categorize impacts
   */
  private categorizeImpacts(
    _findings: EnhancedSecurityIssue[],
    secondaryCategories: string[]
  ): {
    security: string
    architectural?: string
    performance?: string
    business?: string
  } {
    const impacts: any = {
      security: 'Direct security vulnerability - potential for data breach or system compromise',
    }

    if (secondaryCategories.includes('architectural')) {
      impacts.architectural = 'Violates separation of concerns, increases code coupling'
    }

    if (secondaryCategories.includes('performance')) {
      impacts.performance = 'May impact query optimization and caching'
    }

    if (secondaryCategories.includes('business_logic')) {
      impacts.business = 'Potential for unauthorized access to business data'
    }

    return impacts
  }
}

/**
 * Export singleton instance
 */
export const intelligentDeduplicator = new IntelligentDeduplicator()
