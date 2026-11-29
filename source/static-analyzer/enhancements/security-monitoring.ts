/**
 * Security Monitoring and Logging Implementations
 *
 * Comprehensive examples for audit logging, SIEM integration,
 * and security monitoring for production applications.
 */

export interface MonitoringImplementation {
  type: string
  title: string
  description: string
  useCases: string[]
  implementation: string
  integration: string
  alertingRules: string
  complianceReferences: string[]
  additionalResources: string[]
}

/**
 * Comprehensive Audit Logging Implementation
 */
export const AUDIT_LOGGING_IMPLEMENTATION: MonitoringImplementation = {
  type: 'Audit Logging',
  title: 'Implement comprehensive audit logging for security events',
  description:
    'Track all security-relevant events including authentication, authorization failures, data access, and security violations.',
  useCases: [
    'Forensic analysis after security incidents',
    'Compliance requirements (SOC 2, PCI DSS, HIPAA)',
    'Detecting suspicious activity patterns',
    'Performance monitoring and debugging',
  ],
  implementation: `// lib/audit-logger.ts
import { Request } from 'express';
import winston from 'winston';
import 'winston-daily-rotate-file';

export enum AuditEventType {
  AUTH_SUCCESS = 'auth.success',
  AUTH_FAILURE = 'auth.failure',
  AUTH_LOGOUT = 'auth.logout',
  AUTHZ_FAILURE = 'authz.failure',
  DATA_ACCESS = 'data.access',
  DATA_MODIFICATION = 'data.modification',
  SECURITY_VIOLATION = 'security.violation',
  RATE_LIMIT_EXCEEDED = 'rate_limit.exceeded',
  CSRF_DETECTED = 'csrf.detected',
  INJECTION_ATTEMPT = 'injection.attempt',
  PATH_TRAVERSAL_ATTEMPT = 'path_traversal.attempt',
  SSRF_ATTEMPT = 'ssrf.attempt',
}

export interface AuditEvent {
  timestamp: Date;
  eventType: AuditEventType;
  userId?: string;
  sessionId?: string;
  ipAddress: string;
  userAgent: string;
  resource: string;
  action: string;
  result: 'success' | 'failure' | 'blocked';
  severity: 'low' | 'medium' | 'high' | 'critical';
  metadata?: Record<string, any>;
}

export class AuditLogger {
  private logger: winston.Logger;

  constructor() {
    // Create Winston logger with multiple transports
    this.logger = winston.createLogger({
      level: 'info',
      format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.errors({ stack: true }),
        winston.format.json()
      ),
      transports: [
        // Console for development
        new winston.transports.Console({
          format: winston.format.combine(
            winston.format.colorize(),
            winston.format.simple()
          ),
        }),

        // Daily rotate file for all logs
        new winston.transports.DailyRotateFile({
          filename: 'logs/audit-%DATE%.log',
          datePattern: 'YYYY-MM-DD',
          maxSize: '100m',
          maxFiles: '90d', // Keep 90 days
          zippedArchive: true,
        }),

        // Separate file for security events
        new winston.transports.DailyRotateFile({
          filename: 'logs/security-%DATE%.log',
          datePattern: 'YYYY-MM-DD',
          maxSize: '100m',
          maxFiles: '365d', // Keep 1 year for compliance
          level: 'warn', // Only warnings and errors
          zippedArchive: true,
        }),
      ],
    });

    // In production, add remote logging (Datadog, CloudWatch, etc.)
    if (process.env.NODE_ENV === 'production') {
      // Example: Datadog
      // this.logger.add(new DatadogTransport({
      //   apiKey: process.env.DATADOG_API_KEY,
      //   service: 'api-service',
      //   tags: ['env:production']
      // }));
    }
  }

  /**
   * Log a generic audit event
   */
  private log(event: AuditEvent): void {
    const logLevel = this.getLogLevel(event.severity);

    this.logger.log(logLevel, 'Audit Event', {
      ...event,
      timestamp: event.timestamp.toISOString(),
    });

    // Send to SIEM if critical
    if (event.severity === 'critical') {
      this.sendToSIEM(event);
    }
  }

  private getLogLevel(severity: AuditEvent['severity']): string {
    switch (severity) {
      case 'critical':
        return 'error';
      case 'high':
        return 'warn';
      case 'medium':
        return 'info';
      case 'low':
        return 'debug';
    }
  }

  private sendToSIEM(event: AuditEvent): void {
    // Integration with SIEM (Splunk, ELK, etc.)
    // Example: HTTP POST to SIEM endpoint
    if (process.env.SIEM_ENDPOINT) {
      fetch(process.env.SIEM_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': \`Bearer \${process.env.SIEM_API_KEY}\`
        },
        body: JSON.stringify(event)
      }).catch(error => {
        console.error('Failed to send to SIEM:', error);
      });
    }
  }

  /**
   * Extract request metadata
   */
  private getRequestMetadata(req: Request) {
    return {
      ipAddress: req.ip || req.socket.remoteAddress || 'unknown',
      userAgent: req.headers['user-agent'] || 'unknown',
      sessionId: req.sessionID,
      requestId: req.headers['x-request-id'] as string,
    };
  }

  /**
   * Authentication Events
   */
  logAuthSuccess(req: Request, userId: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.AUTH_SUCCESS,
      userId,
      ...this.getRequestMetadata(req),
      resource: 'authentication',
      action: 'login',
      result: 'success',
      severity: 'low',
    });
  }

  logAuthFailure(req: Request, reason: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.AUTH_FAILURE,
      ...this.getRequestMetadata(req),
      resource: 'authentication',
      action: 'login',
      result: 'failure',
      severity: 'medium',
      metadata: { reason },
    });

    // Check for brute force
    this.checkBruteForce(req.ip);
  }

  /**
   * Authorization Events
   */
  logAuthorizationFailure(req: Request, requiredRoles: string[]): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.AUTHZ_FAILURE,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: req.method,
      result: 'blocked',
      severity: 'medium',
      metadata: {
        requiredRoles,
        userRoles: req.user?.roles || [],
      },
    });
  }

  /**
   * Security Violation Events
   */
  logSQLInjectionAttempt(req: Request, payload: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.INJECTION_ATTEMPT,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: 'sql_injection_attempt',
      result: 'blocked',
      severity: 'critical',
      metadata: {
        payload: payload.substring(0, 500), // Limit size
        detectionMethod: 'static_analysis',
      },
    });

    // Immediate alert for injection attempts
    this.sendSecurityAlert({
      type: 'SQL Injection Attempt',
      severity: 'critical',
      user: req.user?.id || 'anonymous',
      ip: req.ip,
      payload,
    });
  }

  logXSSAttempt(req: Request, payload: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.INJECTION_ATTEMPT,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: 'xss_attempt',
      result: 'blocked',
      severity: 'high',
      metadata: {
        payload: payload.substring(0, 500),
        detectionMethod: 'sanitization',
      },
    });
  }

  logPathTraversalAttempt(req: Request, filename: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.PATH_TRAVERSAL_ATTEMPT,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: 'path_traversal_attempt',
      result: 'blocked',
      severity: 'high',
      metadata: {
        filename,
        detectionMethod: 'path_validation',
      },
    });
  }

  logSSRFAttempt(req: Request, url: string): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.SSRF_ATTEMPT,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: 'ssrf_attempt',
      result: 'blocked',
      severity: 'critical',
      metadata: {
        targetUrl: url,
        detectionMethod: 'url_validation',
      },
    });

    this.sendSecurityAlert({
      type: 'SSRF Attempt',
      severity: 'critical',
      user: req.user?.id || 'anonymous',
      ip: req.ip,
      targetUrl: url,
    });
  }

  /**
   * Rate Limiting Events
   */
  logRateLimitExceeded(req: Request, limit: number): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.RATE_LIMIT_EXCEEDED,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: req.path,
      action: 'rate_limit_exceeded',
      result: 'blocked',
      severity: 'medium',
      metadata: { limit },
    });
  }

  /**
   * Data Access Events
   */
  logSensitiveDataAccess(
    req: Request,
    resourceType: string,
    resourceId: string
  ): void {
    this.log({
      timestamp: new Date(),
      eventType: AuditEventType.DATA_ACCESS,
      userId: req.user?.id,
      ...this.getRequestMetadata(req),
      resource: \`\${resourceType}/\${resourceId}\`,
      action: 'read',
      result: 'success',
      severity: 'low',
      metadata: { resourceType, resourceId },
    });
  }

  /**
   * Brute Force Detection
   */
  private async checkBruteForce(ip: string): Promise<void> {
    // Check failed login attempts in last 15 minutes
    // Implementation would query log storage
    // For production, use Redis for fast lookups
    const recentFailures = await this.countRecentAuthFailures(ip, 15);

    if (recentFailures >= 5) {
      this.sendSecurityAlert({
        type: 'Brute Force Detected',
        severity: 'high',
        ip,
        failureCount: recentFailures,
      });

      // Could trigger IP blocking
    }
  }

  private async countRecentAuthFailures(
    ip: string,
    minutes: number
  ): Promise<number> {
    // Implementation would query logs or Redis
    return 0; // Placeholder
  }

  /**
   * Send Security Alert (Slack, PagerDuty, Email)
   */
  private sendSecurityAlert(alert: any): void {
    // Slack webhook
    if (process.env.SLACK_WEBHOOK_URL) {
      fetch(process.env.SLACK_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: \`🚨 Security Alert: \${alert.type}\`,
          attachments: [
            {
              color: 'danger',
              fields: Object.entries(alert).map(([key, value]) => ({
                title: key,
                value: String(value),
                short: true,
              })),
            },
          ],
        }),
      }).catch(console.error);
    }

    // PagerDuty integration for critical alerts
    if (alert.severity === 'critical' && process.env.PAGERDUTY_INTEGRATION_KEY) {
      // PagerDuty API call
    }
  }
}

// Singleton instance
export const auditLogger = new AuditLogger();`,
  integration: `// Integration with Express middleware
import { auditLogger } from './lib/audit-logger';

// Audit middleware - logs all requests
app.use((req, res, next) => {
  const start = Date.now();

  // Log request
  res.on('finish', () => {
    const duration = Date.now() - start;

    // Log based on status code
    if (res.statusCode >= 400) {
      auditLogger.log({
        timestamp: new Date(),
        eventType: 'http.request',
        userId: req.user?.id,
        ipAddress: req.ip,
        userAgent: req.headers['user-agent'] || 'unknown',
        resource: req.path,
        action: req.method,
        result: res.statusCode < 500 ? 'failure' : 'error',
        severity: res.statusCode === 401 || res.statusCode === 403 ? 'medium' : 'low',
        metadata: {
          statusCode: res.statusCode,
          duration,
        },
      });
    }
  });

  next();
});

// Security event detection middleware
app.use((req, res, next) => {
  // Detect SQL injection patterns
  const sqlPatterns = [
    /('|(\\-\\-)|(;)|(\\|\\|)|(\\*))/i,
    /\\b(union|select|insert|update|delete|drop)\\b/i,
  ];

  const checkPayload = (payload: any) => {
    const str = JSON.stringify(payload);
    for (const pattern of sqlPatterns) {
      if (pattern.test(str)) {
        auditLogger.logSQLInjectionAttempt(req, str);
        return res.status(400).json({
          error: 'Invalid input detected',
          code: 'SECURITY_VIOLATION',
        });
      }
    }
  };

  if (req.body) checkPayload(req.body);
  if (req.query) checkPayload(req.query);

  next();
});`,
  alertingRules: `# Alerting Rules for Security Monitoring

## Critical Alerts (Immediate Response)
- SQL Injection attempts
- SSRF attempts
- Multiple failed login attempts (>5 in 15 min)
- Privilege escalation attempts
- Access to highly sensitive data

## High Priority Alerts (Within 1 hour)
- XSS attempts
- Path traversal attempts
- CSRF token validation failures
- Command injection attempts
- Unauthorized API access

## Medium Priority Alerts (Within 24 hours)
- Rate limit exceeded
- Multiple authorization failures
- Suspicious user behavior patterns
- Abnormal data access patterns

## Monitoring Dashboards
- Real-time security event stream
- Failed authentication trends
- API endpoint abuse detection
- Geographic anomaly detection
- User behavior analytics

## SIEM Integration
- Forward all security events to SIEM
- Correlation rules for attack patterns
- Anomaly detection using ML
- Threat intelligence integration`,
  complianceReferences: [
    'SOC 2: CC6.1 - Logical and Physical Access Controls',
    'PCI DSS: 10.1 - Audit Trail for System Components',
    'HIPAA: 164.312(b) - Audit Controls',
    'GDPR: Article 32 - Security of Processing',
    'NIST SP 800-53: AU-2 - Audit Events',
  ],
  additionalResources: [
    'https://github.com/winstonjs/winston',
    'https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html',
    'https://www.elastic.co/guide/en/ecs/current/index.html',
  ],
}

/**
 * Real-time Security Monitoring Implementation
 */
export const REALTIME_MONITORING_IMPLEMENTATION: MonitoringImplementation = {
  type: 'Real-time Monitoring',
  title: 'Implement real-time security monitoring and alerting',
  description:
    'Monitor application security metrics in real-time using Prometheus, Grafana, and custom alerting.',
  useCases: [
    'Detect ongoing attacks in real-time',
    'Performance monitoring for security controls',
    'SLA compliance tracking',
    'Capacity planning',
  ],
  implementation: `// lib/security-metrics.ts
import client from 'prom-client';

export class SecurityMetrics {
  // Counters
  private authAttemptsTotal: client.Counter;
  private authFailuresTotal: client.Counter;
  private authzFailuresTotal: client.Counter;
  private sqlInjectionAttemptsTotal: client.Counter;
  private xssAttemptsTotal: client.Counter;
  private csrfAttemptsTotal: client.Counter;
  private rateLimitExceededTotal: client.Counter;

  // Gauges
  private activeSessions: client.Gauge;

  // Histograms
  private authenticationDuration: client.Histogram;
  private requestDuration: client.Histogram;

  constructor() {
    // Initialize metrics
    this.authAttemptsTotal = new client.Counter({
      name: 'security_auth_attempts_total',
      help: 'Total authentication attempts',
      labelNames: ['result', 'method'],
    });

    this.authFailuresTotal = new client.Counter({
      name: 'security_auth_failures_total',
      help: 'Total authentication failures',
      labelNames: ['reason'],
    });

    this.authzFailuresTotal = new client.Counter({
      name: 'security_authz_failures_total',
      help: 'Total authorization failures',
      labelNames: ['resource', 'action'],
    });

    this.sqlInjectionAttemptsTotal = new client.Counter({
      name: 'security_sql_injection_attempts_total',
      help: 'Total SQL injection attempts detected',
      labelNames: ['endpoint'],
    });

    this.xssAttemptsTotal = new client.Counter({
      name: 'security_xss_attempts_total',
      help: 'Total XSS attempts detected',
      labelNames: ['endpoint'],
    });

    this.csrfAttemptsTotal = new client.Counter({
      name: 'security_csrf_attempts_total',
      help: 'Total CSRF attempts detected',
      labelNames: ['endpoint'],
    });

    this.rateLimitExceededTotal = new client.Counter({
      name: 'security_rate_limit_exceeded_total',
      help: 'Total rate limit violations',
      labelNames: ['endpoint', 'user_type'],
    });

    this.activeSessions = new client.Gauge({
      name: 'security_active_sessions',
      help: 'Number of active user sessions',
      labelNames: ['user_type'],
    });

    this.authenticationDuration = new client.Histogram({
      name: 'security_authentication_duration_seconds',
      help: 'Authentication duration in seconds',
      buckets: [0.1, 0.5, 1, 2, 5],
    });

    this.requestDuration = new client.Histogram({
      name: 'http_request_duration_seconds',
      help: 'HTTP request duration in seconds',
      labelNames: ['method', 'route', 'status_code'],
      buckets: [0.1, 0.5, 1, 2, 5, 10],
    });

    // Start metrics server
    this.startMetricsServer();
  }

  private startMetricsServer(): void {
    const express = require('express');
    const app = express();

    app.get('/metrics', async (req, res) => {
      res.set('Content-Type', client.register.contentType);
      const metrics = await client.register.metrics();
      res.send(metrics);
    });

    const port = process.env.METRICS_PORT || 9090;
    app.listen(port, () => {
      console.log(\`Metrics server listening on port \${port}\`);
    });
  }

  /**
   * Record metrics
   */
  recordAuthAttempt(result: 'success' | 'failure', method: string): void {
    this.authAttemptsTotal.inc({ result, method });
  }

  recordAuthFailure(reason: string): void {
    this.authFailuresTotal.inc({ reason });
  }

  recordAuthzFailure(resource: string, action: string): void {
    this.authzFailuresTotal.inc({ resource, action });
  }

  recordSQLInjectionAttempt(endpoint: string): void {
    this.sqlInjectionAttemptsTotal.inc({ endpoint });
  }

  recordXSSAttempt(endpoint: string): void {
    this.xssAttemptsTotal.inc({ endpoint });
  }

  recordRateLimitExceeded(endpoint: string, userType: string): void {
    this.rateLimitExceededTotal.inc({ endpoint, userType });
  }

  setActiveSessions(count: number, userType: string): void {
    this.activeSessions.set({ user_type: userType }, count);
  }

  recordAuthDuration(duration: number): void {
    this.authenticationDuration.observe(duration);
  }

  recordRequestDuration(
    method: string,
    route: string,
    statusCode: number,
    duration: number
  ): void {
    this.requestDuration.observe(
      { method, route, status_code: statusCode },
      duration
    );
  }
}

export const securityMetrics = new SecurityMetrics();`,
  integration: `// Prometheus + Grafana integration
// prometheus.yml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: 'api-service'
    static_configs:
      - targets: ['localhost:9090']

# Alerting rules
# alerts.yml
groups:
  - name: security_alerts
    interval: 30s
    rules:
      # SQL Injection Detection
      - alert: SQLInjectionAttempts
        expr: rate(security_sql_injection_attempts_total[5m]) > 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "SQL injection attempts detected"
          description: "{{ $value }} SQL injection attempts in the last 5 minutes"

      # Brute Force Detection
      - alert: BruteForceAttack
        expr: rate(security_auth_failures_total[5m]) > 5
        for: 2m
        labels:
          severity: high
        annotations:
          summary: "Potential brute force attack"
          description: "{{ $value }} auth failures per second"

      # Rate Limiting
      - alert: HighRateLimitViolations
        expr: rate(security_rate_limit_exceeded_total[5m]) > 10
        for: 5m
        labels:
          severity: medium
        annotations:
          summary: "High rate limit violations"
          description: "{{ $value }} rate limit violations per second"

# Grafana Dashboard JSON
{
  "dashboard": {
    "title": "Security Monitoring",
    "panels": [
      {
        "title": "Authentication Success Rate",
        "targets": [
          {
            "expr": "rate(security_auth_attempts_total{result=\\"success\\"}[5m])"
          }
        ]
      },
      {
        "title": "Security Violations",
        "targets": [
          {
            "expr": "sum(rate(security_sql_injection_attempts_total[5m]))"
          },
          {
            "expr": "sum(rate(security_xss_attempts_total[5m]))"
          }
        ]
      }
    ]
  }
}`,
  alertingRules: `# Grafana Alert Rules

## Critical (PagerDuty Integration)
- SQL injection attempts > 0 in 5 min
- SSRF attempts > 0 in 5 min
- Authentication failures > 100/min

## High (Slack Alerts)
- XSS attempts > 5 in 5 min
- Authorization failures > 50/min
- Rate limit violations > 1000/min

## Medium (Email Alerts)
- Avg request duration > 2s for 10 min
- Error rate > 1% for 5 min
- Active sessions > 10000`,
  complianceReferences: [
    'NIST SP 800-53: SI-4 - Information System Monitoring',
    'PCI DSS: 10.6 - Review Logs and Security Events',
    'SOC 2: CC7.2 - System Monitoring',
  ],
  additionalResources: [
    'https://prometheus.io/docs/introduction/overview/',
    'https://grafana.com/docs/grafana/latest/',
    'https://github.com/siimon/prom-client',
  ],
}

/**
 * Get all monitoring implementations
 */
export function getAllMonitoringImplementations(): MonitoringImplementation[] {
  return [AUDIT_LOGGING_IMPLEMENTATION, REALTIME_MONITORING_IMPLEMENTATION]
}

/**
 * Get monitoring implementation by type
 */
export function getMonitoringImplementation(type: string): MonitoringImplementation | null {
  const implementations: Record<string, MonitoringImplementation> = {
    'audit-logging': AUDIT_LOGGING_IMPLEMENTATION,
    'realtime-monitoring': REALTIME_MONITORING_IMPLEMENTATION,
  }

  return implementations[type.toLowerCase()] || null
}
