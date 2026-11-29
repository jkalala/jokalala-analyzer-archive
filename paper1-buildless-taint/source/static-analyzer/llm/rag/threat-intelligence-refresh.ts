/**
 * Background Threat Intelligence Refresh Service
 *
 * Provides automated background refresh of threat intelligence data:
 * - CISA KEV (Known Exploited Vulnerabilities)
 * - EPSS (Exploit Prediction Scoring System)
 * - Trending vulnerabilities tracking
 * - Exploit availability monitoring
 *
 * @module threat-intelligence-refresh
 */

// =============================================================================
// Types and Interfaces
// =============================================================================

/**
 * CISA KEV Entry
 */
export interface CISAKevEntry {
  cveID: string
  vendorProject: string
  product: string
  vulnerabilityName: string
  dateAdded: string
  shortDescription: string
  requiredAction: string
  dueDate: string
  knownRansomwareCampaignUse: 'Known' | 'Unknown'
}

/**
 * EPSS Score Entry
 */
export interface EPSSEntry {
  cve: string
  epss: number
  percentile: number
  date: string
}

/**
 * Threat Intelligence Data
 */
export interface ThreatIntelligenceData {
  cisaKev: {
    entries: CISAKevEntry[]
    lastUpdated: Date
    catalogVersion: string
  }
  epss: {
    entries: Map<string, EPSSEntry>
    lastUpdated: Date
  }
  trending: {
    cves: string[]
    lastUpdated: Date
  }
}

/**
 * Refresh configuration
 */
export interface ThreatIntelRefreshConfig {
  /** Enable automatic refresh */
  enabled: boolean
  /** CISA KEV refresh interval (ms) */
  cisaKevIntervalMs: number
  /** EPSS refresh interval (ms) */
  epssIntervalMs: number
  /** Trending CVEs refresh interval (ms) */
  trendingIntervalMs: number
  /** Callback on data refresh */
  onRefresh?: (dataType: 'cisa_kev' | 'epss' | 'trending') => void
  /** Callback on error */
  onError?: (dataType: string, error: Error) => void
}

// Default configuration
const DEFAULT_CONFIG: ThreatIntelRefreshConfig = {
  enabled: true,
  cisaKevIntervalMs: 6 * 60 * 60 * 1000, // 6 hours
  epssIntervalMs: 24 * 60 * 60 * 1000, // 24 hours
  trendingIntervalMs: 1 * 60 * 60 * 1000, // 1 hour
}

// =============================================================================
// Threat Intelligence Refresh Service
// =============================================================================

/**
 * Background Threat Intelligence Refresh Service
 *
 * Manages automatic updates of threat intelligence data sources.
 */
export class ThreatIntelligenceRefreshService {
  private config: ThreatIntelRefreshConfig
  private data: ThreatIntelligenceData
  private timers: {
    cisaKev: NodeJS.Timeout | null
    epss: NodeJS.Timeout | null
    trending: NodeJS.Timeout | null
  } = { cisaKev: null, epss: null, trending: null }
  private isRefreshing: Map<string, boolean> = new Map()

  constructor(config: Partial<ThreatIntelRefreshConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config }
    this.data = {
      cisaKev: {
        entries: [],
        lastUpdated: new Date(0),
        catalogVersion: '',
      },
      epss: {
        entries: new Map(),
        lastUpdated: new Date(0),
      },
      trending: {
        cves: [],
        lastUpdated: new Date(0),
      },
    }
  }

  // ===========================================================================
  // Public API
  // ===========================================================================

  /**
   * Start background refresh
   */
  start(): void {
    if (!this.config.enabled) {
      console.log('[ThreatIntel] Background refresh disabled')
      return
    }

    console.log('[ThreatIntel] Starting background refresh service')

    // Initial refresh
    this.refreshAll()

    // Schedule periodic refreshes
    this.timers.cisaKev = setInterval(
      () => this.refreshCISAKev(),
      this.config.cisaKevIntervalMs
    )

    this.timers.epss = setInterval(
      () => this.refreshEPSS(),
      this.config.epssIntervalMs
    )

    this.timers.trending = setInterval(
      () => this.refreshTrending(),
      this.config.trendingIntervalMs
    )

    console.log('[ThreatIntel] Background refresh started')
  }

  /**
   * Stop background refresh
   */
  stop(): void {
    if (this.timers.cisaKev) {
      clearInterval(this.timers.cisaKev)
      this.timers.cisaKev = null
    }
    if (this.timers.epss) {
      clearInterval(this.timers.epss)
      this.timers.epss = null
    }
    if (this.timers.trending) {
      clearInterval(this.timers.trending)
      this.timers.trending = null
    }

    console.log('[ThreatIntel] Background refresh stopped')
  }

  /**
   * Refresh all data sources
   */
  async refreshAll(): Promise<void> {
    await Promise.all([
      this.refreshCISAKev(),
      this.refreshEPSS(),
      this.refreshTrending(),
    ])
  }

  /**
   * Get current threat intelligence data
   */
  getData(): ThreatIntelligenceData {
    return { ...this.data }
  }

  /**
   * Check if CVE is in CISA KEV
   */
  isKnownExploited(cveId: string): boolean {
    return this.data.cisaKev.entries.some(e => e.cveID === cveId)
  }

  /**
   * Get CISA KEV entry for CVE
   */
  getKevEntry(cveId: string): CISAKevEntry | undefined {
    return this.data.cisaKev.entries.find(e => e.cveID === cveId)
  }

  /**
   * Get EPSS score for CVE
   */
  getEpssScore(cveId: string): EPSSEntry | undefined {
    return this.data.epss.entries.get(cveId)
  }

  /**
   * Get all high-risk CVEs (KEV + high EPSS)
   */
  getHighRiskCves(epssThreshold: number = 0.5): string[] {
    const highRisk = new Set<string>()

    // Add all KEV entries
    for (const entry of this.data.cisaKev.entries) {
      highRisk.add(entry.cveID)
    }

    // Add high EPSS entries
    for (const [cveId, entry] of this.data.epss.entries) {
      if (entry.epss >= epssThreshold) {
        highRisk.add(cveId)
      }
    }

    return Array.from(highRisk)
  }

  /**
   * Get trending CVEs
   */
  getTrendingCves(): string[] {
    return [...this.data.trending.cves]
  }

  /**
   * Get data freshness status
   */
  getStatus(): {
    cisaKev: { fresh: boolean; age: number; entryCount: number }
    epss: { fresh: boolean; age: number; entryCount: number }
    trending: { fresh: boolean; age: number; entryCount: number }
  } {
    const now = Date.now()

    return {
      cisaKev: {
        fresh: now - this.data.cisaKev.lastUpdated.getTime() < this.config.cisaKevIntervalMs,
        age: now - this.data.cisaKev.lastUpdated.getTime(),
        entryCount: this.data.cisaKev.entries.length,
      },
      epss: {
        fresh: now - this.data.epss.lastUpdated.getTime() < this.config.epssIntervalMs,
        age: now - this.data.epss.lastUpdated.getTime(),
        entryCount: this.data.epss.entries.size,
      },
      trending: {
        fresh: now - this.data.trending.lastUpdated.getTime() < this.config.trendingIntervalMs,
        age: now - this.data.trending.lastUpdated.getTime(),
        entryCount: this.data.trending.cves.length,
      },
    }
  }

  // ===========================================================================
  // Private Methods - Data Refresh
  // ===========================================================================

  /**
   * Refresh CISA KEV data
   */
  private async refreshCISAKev(): Promise<void> {
    if (this.isRefreshing.get('cisaKev')) return
    this.isRefreshing.set('cisaKev', true)

    console.log('[ThreatIntel] Refreshing CISA KEV data...')

    try {
      const response = await fetch(
        'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        {
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'Jokalala-Security-Analyzer/1.0',
          },
        }
      )

      if (!response.ok) {
        throw new Error(`CISA KEV fetch failed: ${response.status}`)
      }

      const data = await response.json()

      this.data.cisaKev = {
        entries: data.vulnerabilities || [],
        lastUpdated: new Date(),
        catalogVersion: data.catalogVersion || '',
      }

      console.log(`[ThreatIntel] CISA KEV updated: ${this.data.cisaKev.entries.length} entries`)
      this.config.onRefresh?.('cisa_kev')
    } catch (error) {
      console.error('[ThreatIntel] CISA KEV refresh failed:', error)
      this.config.onError?.('cisa_kev', error instanceof Error ? error : new Error(String(error)))
    } finally {
      this.isRefreshing.set('cisaKev', false)
    }
  }

  /**
   * Refresh EPSS data
   */
  private async refreshEPSS(): Promise<void> {
    if (this.isRefreshing.get('epss')) return
    this.isRefreshing.set('epss', true)

    console.log('[ThreatIntel] Refreshing EPSS data...')

    try {
      // Fetch top EPSS scores (most likely to be exploited)
      const response = await fetch(
        'https://api.first.org/data/v1/epss?order=!epss&limit=10000',
        {
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'Jokalala-Security-Analyzer/1.0',
          },
        }
      )

      if (!response.ok) {
        throw new Error(`EPSS fetch failed: ${response.status}`)
      }

      const data = await response.json()
      const entries = new Map<string, EPSSEntry>()

      for (const entry of data.data || []) {
        entries.set(entry.cve, {
          cve: entry.cve,
          epss: parseFloat(entry.epss) || 0,
          percentile: parseFloat(entry.percentile) || 0,
          date: entry.date,
        })
      }

      this.data.epss = {
        entries,
        lastUpdated: new Date(),
      }

      console.log(`[ThreatIntel] EPSS updated: ${entries.size} entries`)
      this.config.onRefresh?.('epss')
    } catch (error) {
      console.error('[ThreatIntel] EPSS refresh failed:', error)
      this.config.onError?.('epss', error instanceof Error ? error : new Error(String(error)))
    } finally {
      this.isRefreshing.set('epss', false)
    }
  }

  /**
   * Refresh trending CVEs
   */
  private async refreshTrending(): Promise<void> {
    if (this.isRefreshing.get('trending')) return
    this.isRefreshing.set('trending', true)

    console.log('[ThreatIntel] Refreshing trending CVEs...')

    try {
      // Calculate trending from EPSS and KEV data
      const trending: Array<{ cve: string; score: number }> = []

      // High EPSS CVEs
      for (const [cveId, entry] of this.data.epss.entries) {
        if (entry.epss >= 0.1) {
          // >10% exploit probability
          trending.push({
            cve: cveId,
            score: entry.epss * 100,
          })
        }
      }

      // Recent KEV additions (last 30 days)
      const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000)
      for (const entry of this.data.cisaKev.entries) {
        const dateAdded = new Date(entry.dateAdded)
        if (dateAdded >= thirtyDaysAgo) {
          const existing = trending.find(t => t.cve === entry.cveID)
          if (existing) {
            existing.score += 50 // Boost for KEV
          } else {
            trending.push({
              cve: entry.cveID,
              score: 50,
            })
          }
        }
      }

      // Sort by score and take top 100
      trending.sort((a, b) => b.score - a.score)
      this.data.trending = {
        cves: trending.slice(0, 100).map(t => t.cve),
        lastUpdated: new Date(),
      }

      console.log(`[ThreatIntel] Trending updated: ${this.data.trending.cves.length} CVEs`)
      this.config.onRefresh?.('trending')
    } catch (error) {
      console.error('[ThreatIntel] Trending refresh failed:', error)
      this.config.onError?.('trending', error instanceof Error ? error : new Error(String(error)))
    } finally {
      this.isRefreshing.set('trending', false)
    }
  }

  /**
   * Enrich vulnerability with threat intelligence
   */
  enrichVulnerability(cveId: string): {
    cveId: string
    isKnownExploited: boolean
    kevEntry?: CISAKevEntry
    epssScore?: number
    epssPercentile?: number
    isTrending: boolean
    riskLevel: 'critical' | 'high' | 'medium' | 'low'
  } {
    const kevEntry = this.getKevEntry(cveId)
    const epssEntry = this.getEpssScore(cveId)
    const isTrending = this.data.trending.cves.includes(cveId)

    // Calculate risk level
    let riskLevel: 'critical' | 'high' | 'medium' | 'low' = 'low'

    if (kevEntry) {
      riskLevel = 'critical' // Known exploited = critical
    } else if (epssEntry && epssEntry.epss >= 0.5) {
      riskLevel = 'critical' // >50% exploit probability
    } else if (epssEntry && epssEntry.epss >= 0.1) {
      riskLevel = 'high' // >10% exploit probability
    } else if (isTrending || (epssEntry && epssEntry.epss >= 0.01)) {
      riskLevel = 'medium' // Trending or >1% probability
    }

    return {
      cveId,
      isKnownExploited: !!kevEntry,
      kevEntry,
      epssScore: epssEntry?.epss,
      epssPercentile: epssEntry?.percentile,
      isTrending,
      riskLevel,
    }
  }
}

// =============================================================================
// Singleton & Helper Functions
// =============================================================================

let serviceInstance: ThreatIntelligenceRefreshService | null = null

/**
 * Get or create threat intelligence service singleton
 */
export function getThreatIntelligenceService(
  config?: Partial<ThreatIntelRefreshConfig>
): ThreatIntelligenceRefreshService {
  if (!serviceInstance) {
    serviceInstance = new ThreatIntelligenceRefreshService(config)
  }
  return serviceInstance
}

/**
 * Start threat intelligence background refresh
 */
export function startThreatIntelRefresh(config?: Partial<ThreatIntelRefreshConfig>): void {
  const service = getThreatIntelligenceService(config)
  service.start()
}

/**
 * Stop threat intelligence background refresh
 */
export function stopThreatIntelRefresh(): void {
  if (serviceInstance) {
    serviceInstance.stop()
  }
}

/**
 * Enrich CVE with threat intelligence (convenience function)
 */
export function enrichWithThreatIntel(cveId: string): ReturnType<ThreatIntelligenceRefreshService['enrichVulnerability']> {
  const service = getThreatIntelligenceService()
  return service.enrichVulnerability(cveId)
}
