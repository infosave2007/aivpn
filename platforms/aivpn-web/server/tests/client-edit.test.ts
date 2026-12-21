import { expect, test } from 'bun:test'
import { editLimits, limitKbps } from '../../client/src/lib/client-edit'

test('лимиты в кбит/с переводятся в байты/с без потери точности', () => {
  expect(limitKbps(125000)).toBe(1000)
  expect(limitKbps(1)).toBe(0.008)
  expect(editLimits(null, null, 2000, 0.008))
    .toEqual({ bandwidth_limit_up: 250000, bandwidth_limit_down: 1 })
})

test('редактирование одного направления сохраняет остальные настройки после обновления', () => {
  const before = { bandwidth_limit_down: 125000 }
  const now = { bandwidth_limit_down: 250000, priority: 2, dscp_class: 14 }
  expect(editLimits(before, now, undefined, 1000)).toBeUndefined()
  expect(editLimits(before, now, 12, 1000)).toEqual({ ...now, bandwidth_limit_up: 1500 })
  expect(editLimits(before, now, 0, undefined)).toEqual({ priority: 2, dscp_class: 14 })
  expect(editLimits(before, before, undefined, 0)).toBeNull()
})

test('приоритет и лимиты меняются независимо', () => {
  const limits = { bandwidth_limit_up: 1000, dscp_class: 14 }
  expect(editLimits(null, limits, undefined, undefined, 1)).toEqual({ ...limits, priority: 1 })
  expect(editLimits({ priority: 1 }, limits, undefined, undefined, 0)).toEqual(limits)
  expect(editLimits({ priority: 1 }, { priority: 1 }, undefined, undefined, 0)).toBeNull()
  expect(editLimits({ priority: 2 }, { priority: 1 }, 1000, undefined, 2))
    .toEqual({ priority: 1, bandwidth_limit_up: 125000 })
})
