#!/usr/bin/env node

/**
 * Post-install script to verify the platform binary is available.
 */

const fs = require('fs')
const path = require('path')

const PLATFORMS = {
  'win32-x64': '@jokalala-cli/cli-win32-x64',
  'darwin-x64': '@jokalala-cli/cli-darwin-x64',
  'darwin-arm64': '@jokalala-cli/cli-darwin-arm64',
  'linux-x64': '@jokalala-cli/cli-linux-x64',
  'linux-arm64': '@jokalala-cli/cli-linux-arm64',
}

function checkInstallation() {
  const platformKey = `${process.platform}-${process.arch}`
  const packageName = PLATFORMS[platformKey]

  if (!packageName) {
    console.warn(`\nJokalala CLI: Unsupported platform ${platformKey}`)
    console.warn(`  Supported platforms: ${Object.keys(PLATFORMS).join(', ')}`)
    console.warn(
      '  You may need to build from source: cargo install --path cli-rust\n'
    )
    return
  }

  try {
    const packagePath = require.resolve(`${packageName}/package.json`)
    const packageDir = path.dirname(packagePath)
    const binaryName =
      process.platform === 'win32' ? 'jokalala.exe' : 'jokalala'
    const binaryPath = path.join(packageDir, 'bin', binaryName)

    if (fs.existsSync(binaryPath)) {
      if (process.platform !== 'win32') {
        try {
          fs.chmodSync(binaryPath, 0o755)
        } catch {
          // Ignore chmod errors on read-only installs
        }
      }
      console.log(`Jokalala CLI installed successfully for ${platformKey}`)
    } else {
      console.warn(`\nJokalala CLI: Binary not found at ${binaryPath}`)
      console.warn('  Try reinstalling: npm install -g jokalala-cli\n')
    }
  } catch {
    console.warn(`\nJokalala CLI: Platform package ${packageName} not found`)
    console.warn("  This can happen with npm's optional dependency handling.")
    console.warn('  Try: npm install -g jokalala-cli --force\n')
  }
}

checkInstallation()
