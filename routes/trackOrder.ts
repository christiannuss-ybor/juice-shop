/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import { type Request, type Response } from 'express'
import * as db from '../data/mongodb'
import { challenges } from '../data/datacache'

export function trackOrder () {
  return (req: Request, res: Response) => {
    // PATCH (reflectedXssChallenge): always strip the id to [\w-] so no HTML/script
    // payload can be reflected back, regardless of any challenge flag.
    const id = String(req.params.id).replace(/[^\w-]+/g, '')

    // PATCH (noSqlOrdersChallenge): use a structured equality query on the sanitized
    // id instead of building a $where JavaScript predicate by string concatenation,
    // so NoSQL operator/predicate injection (' || true || ') is impossible.
    db.ordersCollection.find({ orderId: id }).then((order: any) => {
      const result = utils.queryResultToJson(order)
      if (result.data[0] === undefined) {
        result.data[0] = { orderId: id }
      }
      res.json(result)
    }, () => {
      res.status(400).json({ error: 'Wrong Param' })
    })
  }
}
