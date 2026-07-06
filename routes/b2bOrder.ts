/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'

export function b2bOrder () {
  return ({ body }: Request, res: Response, _next: NextFunction) => {
    // PATCH (rceChallenge / rceOccupyChallenge): never interpret the client-supplied
    // orderLinesData as code. The previous implementation passed it to safeEval inside
    // a vm context, allowing remote code execution (infinite loop / DoS). The B2B order
    // payload is now treated purely as inert data — it is validated for type/size only.
    const orderLinesData = body.orderLinesData
    if (orderLinesData !== undefined && (typeof orderLinesData !== 'string' || orderLinesData.length > 10000)) {
      res.status(400).json({ error: 'Invalid orderLinesData' })
      return
    }
    res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
