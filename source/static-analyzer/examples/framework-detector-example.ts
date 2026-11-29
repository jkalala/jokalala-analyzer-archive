/**
 * Framework Detector Usage Examples
 */

import { FrameworkDetector } from '../core/framework-detector'

// Initialize the detector
const detector = new FrameworkDetector()

// Example 1: Detect Express.js application
const expressCode = `
  const express = require('express');
  const app = express();

  app.get('/api/users', (req, res) => {
    const userId = req.query.id;
    res.send(\`User: \${userId}\`);
  });
`

const expressFramework = detector.detect(expressCode, 'javascript')
console.log('Express Detection:', expressFramework)
// Output: { name: 'express', confidence: 0.9 }

// Get Express-specific sources and sinks
const expressSources = detector.getFrameworkSources(expressFramework)
console.log('Express Sources:', expressSources)
// Output: ['req.query', 'req.body', 'req.params', ...]

const expressSinks = detector.getFrameworkSinks(expressFramework)
console.log('Express Sinks:', expressSinks)
// Output: Map { 'xss' => ['res.send', 'res.render', ...], ... }

// Check for missing security middleware
const missingMiddleware = detector.checkMissingSecurityMiddleware(
  expressCode,
  expressFramework
)
console.log('Missing Middleware:', missingMiddleware)
// Output: ['helmet', 'cors', 'csurf', ...]

// Example 2: Detect Django application
const djangoCode = `
  from django.http import HttpResponse
  from django.shortcuts import render

  def user_profile(request):
      user_id = request.GET.get('id')
      return HttpResponse(f'User: {user_id}')
`

const djangoFramework = detector.detect(djangoCode, 'python')
console.log('Django Detection:', djangoFramework)
// Output: { name: 'django', confidence: 0.9 }

// Example 3: Detect Flask application
const flaskCode = `
  from flask import Flask, request
  app = Flask(__name__)

  @app.route('/api/users')
  def get_user():
      user_id = request.args.get('id')
      return f'User: {user_id}'
`

const flaskFramework = detector.detect(flaskCode, 'python')
console.log('Flask Detection:', flaskFramework)
// Output: { name: 'flask', confidence: 0.9 }

// Example 4: Detect Spring application
const springCode = `
  import org.springframework.web.bind.annotation.*;

  @RestController
  @RequestMapping("/api")
  public class UserController {
      @GetMapping("/users")
      public ResponseEntity<String> getUser(@RequestParam String id) {
          return ResponseEntity.ok("User: " + id);
      }
  }
`

const springFramework = detector.detect(springCode, 'java')
console.log('Spring Detection:', springFramework)
// Output: { name: 'spring', confidence: 0.9 }

// Example 5: Detect Laravel application
const laravelCode = `
  <?php
  namespace App\\Http\\Controllers;
  use Illuminate\\Http\\Request;

  Route::get('/api/users', function (Request $request) {
      $userId = $request->input('id');
      return response("User: $userId");
  });
`

const laravelFramework = detector.detect(laravelCode, 'php')
console.log('Laravel Detection:', laravelFramework)
// Output: { name: 'laravel', confidence: 0.9 }

// Example 6: Check for missing security features
const insecureExpressCode = `
  const express = require('express');
  const app = express();

  app.post('/api/data', (req, res) => {
    const data = req.body;
    res.send(data);
  });
`

const framework = detector.detect(insecureExpressCode, 'javascript')
const missingFeatures = detector.checkMissingSecurityFeatures(
  insecureExpressCode,
  framework
)
console.log('Missing Security Features:', missingFeatures)
// Output: ['helmet()', 'cors()', 'rateLimit(', 'csrf(']

// Example 7: Secure Express application
const secureExpressCode = `
  const express = require('express');
  const helmet = require('helmet');
  const cors = require('cors');
  const rateLimit = require('express-rate-limit');

  const app = express();

  app.use(helmet());
  app.use(cors());
  app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

  app.post('/api/data', (req, res) => {
    const data = req.body;
    res.json({ success: true });
  });
`

const secureFramework = detector.detect(secureExpressCode, 'javascript')
const secureMissing = detector.checkMissingSecurityMiddleware(
  secureExpressCode,
  secureFramework
)
console.log('Missing Middleware (Secure):', secureMissing)
// Output: ['csurf', 'express-validator'] (fewer missing)

// Example 8: Unknown framework
const unknownCode = `
  function calculateSum(a, b) {
    return a + b;
  }
`

const unknownFramework = detector.detect(unknownCode, 'javascript')
console.log('Unknown Framework:', unknownFramework)
// Output: { name: 'unknown', confidence: 0 }

// Example 9: Get all framework patterns
const allFrameworks: Array<
  'express' | 'django' | 'spring' | 'laravel' | 'flask' | 'rails'
> = ['express', 'django', 'spring', 'laravel', 'flask', 'rails']

for (const name of allFrameworks) {
  const fw = { name, confidence: 0.9 }
  const sources = detector.getFrameworkSources(fw)
  const sinks = detector.getFrameworkSinks(fw)
  const middleware = detector.getFrameworkMiddleware(fw)
  const features = detector.getFrameworkSecurityFeatures(fw)

  console.log(`\n${name.toUpperCase()} Framework:`)
  console.log('  Sources:', sources.length)
  console.log('  Sinks:', sinks.size)
  console.log('  Middleware:', middleware.length)
  console.log('  Security Features:', features.length)
}

export {
  detector,
  djangoFramework,
  expressFramework,
  flaskFramework,
  laravelFramework,
  springFramework,
}
