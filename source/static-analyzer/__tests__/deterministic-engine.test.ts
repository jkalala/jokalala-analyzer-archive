/**
 * Deterministic Engine Tests
 *
 * Tests for Stage 1 of the two-stage architecture.
 * Covers pattern analysis, data flow, taint tracking, and vulnerability detection.
 *
 * Test Categories:
 * - CWE Detection Tests (per vulnerability type)
 * - False Positive Tests (should NOT detect)
 * - Framework Detection Tests
 * - Configuration Tests
 */

import { EnhancedStaticCodeAnalyzer } from '../enhanced-static-analyzer-v2'

describe('DeterministicEngine', () => {
  let analyzer: EnhancedStaticCodeAnalyzer

  beforeEach(() => {
    analyzer = new EnhancedStaticCodeAnalyzer()
  })

  describe('CWE-89: SQL Injection Detection', () => {
    it('should detect string concatenation in SQL query', async () => {
      const code = `
        const userId = req.params.id;
        const query = "SELECT * FROM users WHERE id = '" + userId + "'";
        db.query(query);
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
      const sqlInjection = result.securityIssues.find(
        i => i.cweId === 'CWE-89' || i.type.includes('sql')
      )
      expect(sqlInjection).toBeDefined()
    })

    it('should detect template literal in SQL query', async () => {
      const code = `
        const username = req.body.username;
        const query = \`SELECT * FROM users WHERE username = '\${username}'\`;
        connection.execute(query);
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should NOT flag parameterized queries', async () => {
      const code = `
        const userId = req.params.id;
        const query = "SELECT * FROM users WHERE id = ?";
        db.query(query, [userId]);
      `

      const result = await analyzer.analyze(code, 'javascript')

      const sqlInjection = result.securityIssues.find(
        i => i.cweId === 'CWE-89' && i.severity === 'critical'
      )
      expect(sqlInjection).toBeUndefined()
    })

    it('should detect Python SQL injection', async () => {
      const code = `
        user_id = request.args.get('id')
        cursor.execute("SELECT * FROM users WHERE id = '" + user_id + "'")
      `

      const result = await analyzer.analyze(code, 'python')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })
  })

  describe('CWE-79: Cross-Site Scripting (XSS)', () => {
    it('should detect innerHTML assignment with user input', async () => {
      const code = `
        const userInput = document.getElementById('input').value;
        document.getElementById('output').innerHTML = userInput;
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
      const xss = result.securityIssues.find(
        i => i.cweId === 'CWE-79' || i.type.includes('xss')
      )
      expect(xss).toBeDefined()
    })

    it('should detect document.write with user data', async () => {
      const code = `
        const name = new URLSearchParams(window.location.search).get('name');
        document.write('<h1>Hello ' + name + '</h1>');
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should NOT flag textContent assignment', async () => {
      const code = `
        const userInput = document.getElementById('input').value;
        document.getElementById('output').textContent = userInput;
      `

      const result = await analyzer.analyze(code, 'javascript')

      const xss = result.securityIssues.find(
        i => i.cweId === 'CWE-79' && i.severity === 'critical'
      )
      expect(xss).toBeUndefined()
    })
  })

  describe('CWE-78: Command Injection', () => {
    it('should detect exec with user input', async () => {
      const code = `
        const filename = req.query.file;
        exec('cat ' + filename, (err, stdout) => {
          res.send(stdout);
        });
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
      const cmdInjection = result.securityIssues.find(
        i => i.cweId === 'CWE-78' || i.type.includes('command')
      )
      expect(cmdInjection).toBeDefined()
    })

    it('should detect Python os.system with user input', async () => {
      const code = `
        filename = request.args.get('file')
        os.system('cat ' + filename)
      `

      const result = await analyzer.analyze(code, 'python')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should mark a hardcoded exec as a literal command', async () => {
      const code = `
        exec('ls -la /var/log', (err, stdout) => {
          console.log(stdout);
        });
      `

      const result = await analyzer.analyze(code, 'javascript')

      const cmdInjection = result.securityIssues.find(i => i.cweId === 'CWE-78')
      expect(cmdInjection).toBeDefined()
      const gate = (
        cmdInjection?.additionalInfo as {
          precisionGate?: { source_kind?: string }
        }
      )?.precisionGate
      expect(gate?.source_kind).toBe('literal')
    })
  })

  describe('CWE-22: Path Traversal', () => {
    it('should detect file read with user-controlled path', async () => {
      const code = `
        const filename = req.params.file;
        const content = fs.readFileSync('/uploads/' + filename);
        res.send(content);
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should detect sendFile with user input', async () => {
      const code = `
        app.get('/download/:file', (req, res) => {
          res.sendFile('/files/' + req.params.file);
        });
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })
  })

  describe('CWE-798: Hardcoded Credentials', () => {
    it('should detect hardcoded API key', async () => {
      const code = `
        const API_KEY = 'sk-1234567890abcdefghijklmnop';
        fetch(url, { headers: { 'Authorization': 'Bearer ' + API_KEY } });
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
      const hardcoded = result.securityIssues.find(
        i => i.cweId === 'CWE-798' || i.type.includes('hardcoded')
      )
      expect(hardcoded).toBeDefined()
    })

    it('should detect hardcoded password', async () => {
      const code = `
        const password = 'supersecret123';
        db.connect({ user: 'admin', password: password });
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should NOT flag environment variable usage', async () => {
      const code = `
        const apiKey = process.env.API_KEY;
        fetch(url, { headers: { 'Authorization': 'Bearer ' + apiKey } });
      `

      const result = await analyzer.analyze(code, 'javascript')

      const hardcoded = result.securityIssues.find(
        i => i.cweId === 'CWE-798'
      )
      expect(hardcoded).toBeUndefined()
    })
  })

  describe('CWE-327: Weak Cryptography', () => {
    it('should detect MD5 usage', async () => {
      const code = `
        const hash = crypto.createHash('md5').update(password).digest('hex');
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })

    it('should detect SHA1 usage', async () => {
      const code = `
        const hash = crypto.createHash('sha1').update(data).digest('hex');
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.securityIssues.length).toBeGreaterThan(0)
    })
  })

  describe('Framework Detection', () => {
    it('should detect Express.js framework', async () => {
      const code = `
        const express = require('express');
        const app = express();

        app.get('/users', (req, res) => {
          res.json({ users: [] });
        });

        app.listen(3000);
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.metadata?.framework?.name).toBe('express')
    })

    it('should detect Django framework', async () => {
      const code = `
        from django.http import HttpResponse
        from django.views import View

        class UserView(View):
            def get(self, request):
                return HttpResponse('Hello')
      `

      const result = await analyzer.analyze(code, 'python')

      expect(result.metadata?.framework?.name).toBe('django')
    })
  })

  describe('Quality Metrics', () => {
    it('should calculate cyclomatic complexity', async () => {
      const code = `
        function complex(a, b, c) {
          if (a > 0) {
            if (b > 0) {
              return a + b;
            } else {
              return a - b;
            }
          } else if (c > 0) {
            return c;
          } else {
            return 0;
          }
        }
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.qualityMetrics.cyclomaticComplexity).toBeGreaterThan(1)
    })

    it('should count lines of code', async () => {
      const code = `
        const a = 1;
        const b = 2;
        const c = 3;
        console.log(a + b + c);
      `

      const result = await analyzer.analyze(code, 'javascript')

      expect(result.qualityMetrics.linesOfCode).toBeGreaterThan(0)
      expect(result.qualityMetrics.nonEmptyLines).toBeGreaterThan(0)
    })
  })

  describe('Configuration', () => {
    it('should respect disabled CWEs', async () => {
      const analyzerWithConfig = new EnhancedStaticCodeAnalyzer({
        disabledCWEs: ['CWE-89'],
      })

      const code = `
        const query = "SELECT * FROM users WHERE id = '" + userId + "'";
      `

      const result = await analyzerWithConfig.analyze(code, 'javascript')

      const sqlInjection = result.securityIssues.find(i => i.cweId === 'CWE-89')
      expect(sqlInjection).toBeUndefined()
    })

    it('should respect severity overrides', async () => {
      const analyzerWithConfig = new EnhancedStaticCodeAnalyzer({
        severityOverrides: { 'CWE-79': 'low' },
      })

      const code = `
        document.innerHTML = userInput;
      `

      const result = await analyzerWithConfig.analyze(code, 'javascript')

      const xss = result.securityIssues.find(i => i.cweId === 'CWE-79')
      if (xss) {
        expect(xss.severity).toBe('low')
      }
    })
  })
})
