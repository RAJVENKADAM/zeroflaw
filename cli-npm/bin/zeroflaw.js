#!/usr/bin/env node
'use strict'

const fs = require('fs')
const path = require('path')
const os = require('os')
const https = require('https')
const { spawn } = require('child_process')

const releaseRepository = process.env.ZEROFLAW_RELEASE_REPO || 'Rajvenkadam/zeroflaw'
const localBinary = process.env.ZEROFLAW_LOCAL_BIN

function platformAsset() {
  const platform = process.platform
  const architecture = process.arch

  if (platform === 'win32' && architecture === 'x64') return 'zeroflaw-windows-x64.exe'
  if (platform === 'darwin' && architecture === 'arm64') return 'zeroflaw-macos-arm64'
  if (platform === 'linux' && architecture === 'x64') return 'zeroflaw-linux-x64'
  throw new Error(`ZeroFlaw has no native binary for ${platform}/${architecture}.`)
}

function download(url, destination, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const request = https.get(url, (response) => {
      if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
        response.resume()
        if (redirectsLeft === 0) {
          reject(new Error('Too many redirects while downloading the ZeroFlaw binary.'))
          return
        }
        const redirectedUrl = new URL(response.headers.location, url)
        if (redirectedUrl.protocol !== 'https:') {
          reject(new Error('Refusing an insecure redirect while downloading the ZeroFlaw binary.'))
          return
        }
        download(redirectedUrl, destination, redirectsLeft - 1).then(resolve, reject)
        return
      }

      if (response.statusCode !== 200) {
        response.resume()
        reject(new Error(`Binary download failed with HTTP ${response.statusCode}.`))
        return
      }

      const output = fs.createWriteStream(destination, { flags: 'wx', mode: 0o755 })
      response.pipe(output)
      output.on('finish', () => output.close(resolve))
      output.on('error', (error) => {
        response.destroy()
        output.close(() => reject(error))
      })
      response.on('error', (error) => {
        output.close(() => reject(error))
      })
    })

    request.on('error', reject)
  })
}

async function getBinaryPath() {
  if (localBinary) {
    const resolved = path.resolve(localBinary)
    await fs.promises.access(resolved, fs.constants.X_OK).catch(() => {
      throw new Error(`Local binary is missing or not executable: ${resolved}`)
    })
    return resolved
  }

  const asset = platformAsset()
  const cacheDirectory = path.join(os.homedir(), '.zeroflaw', 'bin')
  const cachedBinary = path.join(cacheDirectory, asset)
  await fs.promises.mkdir(cacheDirectory, { recursive: true })

  try {
    await fs.promises.access(cachedBinary, fs.constants.X_OK)
    return cachedBinary
  } catch {
    const temporaryBinary = path.join(cacheDirectory, `${asset}.download-${process.pid}`)
    await fs.promises.rm(temporaryBinary, { force: true })
    const url = `https://github.com/${releaseRepository}/releases/latest/download/${asset}`
    try {
      await download(url, temporaryBinary)
      if (process.platform !== 'win32') {
        await fs.promises.chmod(temporaryBinary, 0o755)
      }
      await fs.promises.rename(temporaryBinary, cachedBinary)
    } catch (error) {
      await fs.promises.rm(temporaryBinary, { force: true })
      throw error
    }
  }

  return cachedBinary
}

async function main() {
  const binaryPath = await getBinaryPath()
  const child = spawn(binaryPath, process.argv.slice(2), { stdio: 'inherit', windowsHide: true })
  child.on('error', (error) => {
    console.error(`Unable to start ZeroFlaw binary: ${error.message}`)
    process.exitCode = 1
  })
  child.on('exit', (code, signal) => {
    process.exitCode = code === null ? 1 : code
    if (signal) console.error(`ZeroFlaw exited after signal ${signal}.`)
  })
}

main().catch((error) => {
  console.error(`ZeroFlaw launcher: ${error.message}`)
  process.exitCode = 1
})
