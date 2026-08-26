/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateOrLoopbackIP (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(p => parseInt(p, 10))
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [a, b, c, d] = parts
    if (a === 127) return true
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 169 && b === 254) return true
    if (a === 0) return true
    return false
  } else if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase().trim()
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || normalized === '::0001') {
      return true
    }
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') {
      return true
    }
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true
    }
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) {
      return true
    }
    if (normalized.startsWith('::ffff:')) {
      const ipv4Part = normalized.slice(7)
      if (net.isIPv4(ipv4Part)) {
        return isPrivateOrLoopbackIP(ipv4Part)
      }
    }
    return false
  }
  return true
}

async function resolveHostToIPs (hostname: string): Promise<string[]> {
  try {
    const addresses = await dns.promises.lookup(hostname, { all: true })
    return addresses.map(addr => addr.address)
  } catch {
    return []
  }
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsed = new URL(urlStr)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false
    }
    const hostname = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname
    if (!hostname) {
      return false
    }
    const ips = await resolveHostToIPs(hostname)
    if (ips.length === 0) {
      return false
    }
    for (const ip of ips) {
      if (isPrivateOrLoopbackIP(ip)) {
        return false
      }
    }
    return true
  } catch {
    return false
  }
}

async function fetchWithSSRFProtection (urlStr: string): Promise<Response> {
  let currentUrl = urlStr
  const maxRedirects = 5

  for (let i = 0; i < maxRedirects; i++) {
    if (!(await isSafeUrl(currentUrl))) {
      throw new Error('SSRF protection: Unsafe or invalid URL')
    }

    const response = await fetch(currentUrl, { redirect: 'manual' })
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location')
      if (!location) {
        return response
      }
      currentUrl = new URL(location, currentUrl).toString()
    } else {
      return response
    }
  }

  throw new Error('SSRF protection: Too many redirects')
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const response = await fetchWithSSRFProtection(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
