#!/usr/bin/env node
/**
 * Writes dist/@jokalala-cli/cli-<platform>/package.json during release.
 * Env: PLATFORM, OS, CPU, VERSION
 */
const fs = require('fs')

const platform = process.env.PLATFORM
const version = process.env.VERSION
const os = process.env.OS
const cpu = process.env.CPU

if (!platform || !version || !os || !cpu) {
  console.error('PLATFORM, OS, CPU, and VERSION are required')
  process.exit(1)
}

const pkg = {
  name: `@jokalala-cli/cli-${platform}`,
  version,
  description: `Jokalala CLI binary for ${platform}`,
  os: [os],
  cpu: [cpu],
  files: ['bin', 'LICENSE'],
  license: 'MIT',
  repository: {
    type: 'git',
    url: 'https://github.com/jkalala/jokalala.git',
    directory: 'cli-rust',
  },
  publishConfig: { access: 'public' },
  preferUnplugged: true,
}

const dir = `dist/@jokalala-cli/cli-${platform}`
fs.mkdirSync(dir, { recursive: true })
fs.writeFileSync(`${dir}/package.json`, JSON.stringify(pkg, null, 2) + '\n')
