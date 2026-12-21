import type { ClientQos } from './api';

const BYTES_PER_KBIT = 125;

export function limitKbps(bytes?: number): number | undefined {
  return bytes ? bytes / BYTES_PER_KBIT : undefined;
}

// Сервер заменяет объект QoS целиком. Меняем только отредактированные поля,
// сохраняя актуальные значения второго лимита, DSCP и приоритета.
export function editLimits(
  original: ClientQos | null | undefined,
  latest: ClientQos | null | undefined,
  up: number | undefined,
  down: number | undefined,
  priority = original?.priority ?? 0,
): ClientQos | null | undefined {
  const result = { ...latest };
  let changed = false;
  for (const [field, value] of [
    ['bandwidth_limit_up', up], ['bandwidth_limit_down', down],
  ] as const) {
    if ((value || undefined) === limitKbps(original?.[field])) continue;
    changed = true;
    if (value) result[field] = Math.round(value * BYTES_PER_KBIT);
    else delete result[field];
  }
  if (priority !== (original?.priority ?? 0)) {
    changed = true;
    if (priority === 0) delete result.priority;
    else result.priority = priority;
  }
  if (!changed) return undefined;
  return Object.keys(result).length ? result : null;
}
