/**
 * Framework-Specific Source/Sink Extraction Example
 *
 * Demonstrates how to use the FrameworkDetector to extract
 * framework-specific taint sources and sinks for vulnerability analysis.
 */

import { FrameworkDetector } from '../core/framework-detector'

// Initialize the detector
const detector = new FrameworkDetector()

// Example 1: Express.js Application
console.log('=== Express.js Example ===')
const expressCode = `
  const express = require('express');
  const app = express();

  app.get('/user', (req, res) => {
    const userId = req.query.id;
    const query = "SELECT * FROM users WHERE id = " + userId;
    db.query(query, (err, results) => {
      res.send(results);
    });
  });
`

const expressFramework = detector.detect(expressCode, 'javascript')
console.log('Detected Framework:', expressFramework.name)
console.log('Confidence:', expressFramework.confidence)

const expressSources = detector.getFrameworkSources(expressFramework)
console.log('\nExpress Sources (User Input Entry Points):')
expressSources.forEach(source => console.log(`  - ${source}`))

const expressSinks = detector.getFrameworkSinks(expressFramework)
console.log('\nExpress Sinks (Dangerous Operations):')
expressSinks.forEach((sinks, vulnType) => {
  console.log(`  ${vulnType}:`)
  sinks.forEach(sink => console.log(`    - ${sink}`))
})

// Example 2: Django Application
console.log('\n=== Django Example ===')
const djangoCode = `
  from django.http import HttpResponse
  from django.shortcuts import render

  def user_profile(request):
      user_id = request.GET.get('id')
      query = f"SELECT * FROM users WHERE id = {user_id}"
      cursor.execute(query)
      return HttpResponse(cursor.fetchone())
`

const djangoFramework = detector.detect(djangoCode, 'python')
console.log('Detected Framework:', djangoFramework.name)
console.log('Confidence:', djangoFramework.confidence)

const djangoSources = detector.getFrameworkSources(djangoFramework)
console.log('\nDjango Sources:')
djangoSources.forEach(source => console.log(`  - ${source}`))

const djangoSinks = detector.getFrameworkSinks(djangoFramework)
console.log('\nDjango Sinks:')
djangoSinks.forEach((sinks, vulnType) => {
  console.log(`  ${vulnType}:`)
  sinks.forEach(sink => console.log(`    - ${sink}`))
})

// Example 3: Spring Application
console.log('\n=== Spring Example ===')
const springCode = `
  import org.springframework.web.bind.annotation.*;

  @RestController
  @RequestMapping("/api")
  public class UserController {
      @GetMapping("/user")
      public ResponseEntity<String> getUser(@RequestParam String id) {
          String query = "SELECT * FROM users WHERE id = " + id;
          return ResponseEntity.ok(jdbcTemplate.query(query));
      }
  }
`

const springFramework = detector.detect(springCode, 'java')
console.log('Detected Framework:', springFramework.name)
console.log('Confidence:', springFramework.confidence)

const springSources = detector.getFrameworkSources(springFramework)
console.log('\nSpring Sources:')
springSources.forEach(source => console.log(`  - ${source}`))

const springSinks = detector.getFrameworkSinks(springFramework)
console.log('\nSpring Sinks:')
springSinks.forEach((sinks, vulnType) => {
  console.log(`  ${vulnType}:`)
  sinks.forEach(sink => console.log(`    - ${sink}`))
})

// Example 4: Laravel Application
console.log('\n=== Laravel Example ===')
const laravelCode = `
  <?php
  namespace App\\Http\\Controllers;
  use Illuminate\\Http\\Request;

  Route::get('/user', function (Request $request) {
      $userId = $request->input('id');
      $query = "SELECT * FROM users WHERE id = " . $userId;
      return response(DB::select($query));
  });
`

const laravelFramework = detector.detect(laravelCode, 'php')
console.log('Detected Framework:', laravelFramework.name)
console.log('Confidence:', laravelFramework.confidence)

const laravelSources = detector.getFrameworkSources(laravelFramework)
console.log('\nLaravel Sources:')
laravelSources.forEach(source => console.log(`  - ${source}`))

const laravelSinks = detector.getFrameworkSinks(laravelFramework)
console.log('\nLaravel Sinks:')
laravelSinks.forEach((sinks, vulnType) => {
  console.log(`  ${vulnType}:`)
  sinks.forEach(sink => console.log(`    - ${sink}`))
})

// Example 5: Using Sources and Sinks for Taint Analysis
console.log('\n=== Taint Analysis Integration Example ===')

function analyzeTaintFlow(code: string, language: string) {
  const framework = detector.detect(code, language)

  if (framework.name === 'unknown') {
    console.log('No framework detected, using generic analysis')
    return
  }

  console.log(`\nAnalyzing ${framework.name} code for taint flows...`)

  const sources = detector.getFrameworkSources(framework)
  const sinks = detector.getFrameworkSinks(framework)

  // Check if code contains any sources
  const foundSources = sources.filter(source => code.includes(source))
  if (foundSources.length > 0) {
    console.log('Found taint sources:')
    foundSources.forEach(source => console.log(`  - ${source}`))
  }

  // Check if code contains any sinks
  const foundSinks: Array<{ type: string; sink: string }> = []
  sinks.forEach((sinkList, vulnType) => {
    sinkList.forEach(sink => {
      if (code.includes(sink)) {
        foundSinks.push({ type: vulnType, sink })
      }
    })
  })

  if (foundSinks.length > 0) {
    console.log('Found dangerous sinks:')
    foundSinks.forEach(({ type, sink }) => {
      console.log(`  - ${sink} (${type})`)
    })
  }

  if (foundSources.length > 0 && foundSinks.length > 0) {
    console.log('\n⚠️  WARNING: Potential vulnerability detected!')
    console.log('Untrusted data from sources may flow to dangerous sinks.')
    console.log(
      'Recommendation: Implement proper input validation and sanitization.'
    )
  }
}

// Analyze the Express example
analyzeTaintFlow(expressCode, 'javascript')

// Example 6: Framework-Specific Security Recommendations
console.log('\n=== Framework-Specific Security Recommendations ===')

function getSecurityRecommendations(framework: string) {
  const recommendations: Record<string, string[]> = {
    express: [
      'Use parameterized queries or ORMs (e.g., Sequelize, TypeORM)',
      'Sanitize HTML output with libraries like DOMPurify or escape-html',
      'Use helmet() middleware for security headers',
      'Implement CSRF protection with csurf middleware',
      'Validate and sanitize all user inputs with express-validator',
    ],
    django: [
      'Always use parameterized queries or Django ORM',
      'Use Django template auto-escaping (enabled by default)',
      'Enable CSRF protection (enabled by default)',
      'Use Django forms for input validation',
      'Set SECURE_SSL_REDIRECT = True in production',
    ],
    spring: [
      'Use JdbcTemplate with parameterized queries',
      'Enable Spring Security for authentication and authorization',
      'Use @Valid annotation for input validation',
      'Configure CSRF protection in SecurityConfig',
      'Use Thymeleaf with auto-escaping for templates',
    ],
    laravel: [
      'Use Eloquent ORM or query builder with parameter binding',
      'Use Blade templates with {{ }} for auto-escaping',
      'Enable CSRF protection with @csrf directive',
      'Validate inputs with Laravel validation rules',
      'Use middleware for authentication and authorization',
    ],
  }

  return recommendations[framework] || []
}

console.log('Express.js Security Best Practices:')
getSecurityRecommendations('express').forEach((rec, i) => {
  console.log(`  ${i + 1}. ${rec}`)
})

console.log('\nDjango Security Best Practices:')
getSecurityRecommendations('django').forEach((rec, i) => {
  console.log(`  ${i + 1}. ${rec}`)
})

console.log('\n✅ Framework-specific source/sink extraction complete!')
console.log('This enables accurate taint analysis and vulnerability detection.')
