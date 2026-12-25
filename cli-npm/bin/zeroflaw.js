#!/usr/bin/env node
'use strict'

const fs = require('fs')
const path = require('path')
const os = require('os')
const https = require('https')
const { spawn, execFileSync } = require('child_process')
const pkg = require('../package.json')

const releaseRepository = process.env.ZEROFLAW_RELEASE_REPO || 'RAJVENKADAM/zeroflaw'
const localBinary = process.env.ZEROFLAW_LOCAL_BIN

function platformInfo() {
  const platform = process.platform
  const architecture = process.arch

  if (platform === 'win32' && architecture === 'x64') {
    return { archive: 'zeroflaw-windows-x64.zip', binary: 'zeroflaw-windows-x64.exe', type: 'zip' }
  }
  if (platform === 'darwin' && architecture === 'arm64') {
    return { archive: 'zeroflaw-macos-arm64.tar.gz', binary: 'zeroflaw-macos-arm64', type: 'tgz' }
  }
  if (platform === 'linux' && architecture === 'x64') {
    return { archive: 'zeroflaw-linux-x64.tar.gz', binary: 'zeroflaw-linux-x64', type: 'tgz' }
  }
  throw new Error(`ZeroFlaw has no native binary for ${platform}/${architecture}.`)
}

function formatMB(bytes) {
  return (bytes / (1024 * 1024)).toFixed(1)
}

function renderProgress(downloaded, total) {
  const isTty = Boolean(process.stderr.isTTY)
  const prefix = isTty ? '\r\x1b[K' : '\r'

  if (!total || total <= 0) {
    process.stderr.write(`${prefix}Downloading ZeroFlaw... ${formatMB(downloaded)} MB`)
    return
  }

  const ratio = Math.min(1, downloaded / total)
  const percent = Math.floor(ratio * 100)
  const width = 16
  const filled = Math.round(width * ratio)
  const arrow = filled < width ? '>' : ''
  const empty = Math.max(0, width - filled - (filled < width ? 1 : 0))
  const bar = '='.repeat(filled) + arrow + ' '.repeat(empty)

  process.stderr.write(
    `${prefix}Downloading ZeroFlaw [${bar}] ${percent}% (${formatMB(downloaded)}/${formatMB(total)} MB)`
  )
}

function downloadWithRetry(url, destination, redirectsLeft = 5, retriesLeft = 3) {
  return new Promise((resolve, reject) => {
    let settled = false
    let responseStream
    let output

    const retryOrReject = (error) => {
      if (settled) return
      settled = true
      if (responseStream) responseStream.destroy()
      if (output) output.destroy()
      if (retriesLeft === 0) {
        reject(error)
        return
      }

      process.stderr.write(`\nDownload interrupted (${error.message}). Retrying (${retriesLeft} left)...\n`)
      setTimeout(() => {
        downloadWithRetry(url, destination, redirectsLeft, retriesLeft - 1).then(resolve, reject)
      }, 1500)
    }

    const request = https.get(url, { headers: { 'User-Agent': `zeroflaw-cli/${pkg.version}` } }, (response) => {
      responseStream = response
      if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
        response.resume()
        if (redirectsLeft === 0) {
          settled = true
          reject(new Error('Too many redirects while downloading the ZeroFlaw binary.'))
          return
        }
        const redirectedUrl = new URL(response.headers.location, url)
        if (redirectedUrl.protocol !== 'https:') {
          settled = true
          reject(new Error('Refusing an insecure redirect while downloading the ZeroFlaw binary.'))
          return
        }
        settled = true
        downloadWithRetry(redirectedUrl.toString(), destination, redirectsLeft - 1, retriesLeft).then(resolve, reject)
        return
      }

      if (response.statusCode !== 200) {
        response.resume()
        const error = new Error(`Binary download failed with HTTP ${response.statusCode}.`)
        if (response.statusCode === 429 || response.statusCode >= 500) {
          retryOrReject(error)
        } else {
          settled = true
          reject(error)
        }
        return
      }

      const totalBytes = Number(response.headers['content-length'] || 0)
      let downloadedBytes = 0
      let lastDraw = 0

      output = fs.createWriteStream(destination, { flags: 'w', mode: 0o755 })

      response.on('data', (chunk) => {
        downloadedBytes += chunk.length
        const now = Date.now()
        if (now - lastDraw >= 120 || downloadedBytes === totalBytes) {
          lastDraw = now
          renderProgress(downloadedBytes, totalBytes)
        }
      })

      response.pipe(output)
      output.on('finish', () => {
        if (settled) return
        settled = true
        renderProgress(downloadedBytes, totalBytes || downloadedBytes)
        process.stderr.write('\n')
        output.close(resolve)
      })
      output.on('error', (error) => {
        retryOrReject(error)
      })
      response.on('error', (error) => {
        retryOrReject(error)
      })
    })

    request.setTimeout(30000, () => {
      request.destroy(new Error('Download stalled for 30 seconds.'))
    })

    request.on('error', (error) => {
      retryOrReject(error)
    })
  })
}

function extractArchive(archivePath, targetDir, type) {
  if (type === 'zip') {
    if (process.platform === 'win32') {
      try {
        execFileSync('tar', ['-xf', archivePath, '-C', targetDir], { stdio: 'ignore' })
        return
      } catch {
        execFileSync('powershell', [
          '-NoProfile',
          '-Command',
          `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${targetDir.replace(/'/g, "''")}' -Force`
        ], { stdio: 'ignore' })
        return
      }
    }
    execFileSync('unzip', ['-o', archivePath, '-d', targetDir], { stdio: 'ignore' })
  } else {
    execFileSync('tar', ['-xzf', archivePath, '-C', targetDir], { stdio: 'ignore' })
  }
}

async function getBinaryPath() {
  if (localBinary) {
    const resolved = path.resolve(localBinary)
    await fs.promises.access(resolved, fs.constants.X_OK).catch(() => {
      throw new Error(`Local binary is missing or not executable: ${resolved}`)
    })
    return resolved
  }

  const info = platformInfo()
  const cacheDirectory = path.join(os.homedir(), '.zeroflaw', 'bin', pkg.version)
  const cachedBinary = path.join(cacheDirectory, info.binary)
  await fs.promises.mkdir(cacheDirectory, { recursive: true })

  try {
    await fs.promises.access(cachedBinary, fs.constants.X_OK)
    return cachedBinary
  } catch {
    const tempArchive = path.join(cacheDirectory, `${info.archive}.download-${process.pid}`)
    const tempExtractDir = path.join(cacheDirectory, `extract-${process.pid}`)
    await fs.promises.rm(tempArchive, { force: true })
    await fs.promises.rm(tempExtractDir, { recursive: true, force: true })
    await fs.promises.mkdir(tempExtractDir, { recursive: true })

    const archiveUrl = `https://github.com/${releaseRepository}/releases/latest/download/${info.archive}`
    const fallbackRawUrl = `https://github.com/${releaseRepository}/releases/latest/download/${info.binary}`

    try {
      try {
        await downloadWithRetry(archiveUrl, tempArchive)
        process.stderr.write('Extracting ZeroFlaw CLI...\n')
        extractArchive(tempArchive, tempExtractDir, info.type)
        const extractedBinary = path.join(tempExtractDir, info.binary)
        if (process.platform !== 'win32') {
          await fs.promises.chmod(extractedBinary, 0o755)
        }
        await fs.promises.rename(extractedBinary, cachedBinary)
      } catch (archiveErr) {
        if (!String(archiveErr.message).includes('HTTP 404')) throw archiveErr
        await downloadWithRetry(fallbackRawUrl, tempArchive)
        if (process.platform !== 'win32') {
          await fs.promises.chmod(tempArchive, 0o755)
        }
        await fs.promises.rename(tempArchive, cachedBinary)
      }
    } finally {
      await fs.promises.rm(tempArchive, { force: true })
      await fs.promises.rm(tempExtractDir, { recursive: true, force: true })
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