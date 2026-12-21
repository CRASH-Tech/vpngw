import { computed, ref, type Ref } from 'vue'

// Sorting of a table's rows in the browser: a column key and a direction.
export type SortValue = string | number | undefined

// compareValues: numbers by value, text by locale with numbers in it in
// order ("10.0.0.9" before "10.0.0.10"); empty last.
export function compareValues(a: SortValue, b: SortValue): number {
  const ea = a === undefined || a === ''
  const eb = b === undefined || b === ''
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1
  if (typeof a === 'number' && typeof b === 'number') return a - b
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' })
}

export function sortRows<T>(rows: T[], value: (r: T) => SortValue, desc: boolean): T[] {
  return [...rows].sort((x, y) => {
    const c = compareValues(value(x), value(y))
    // Empty stays last whichever way.
    const vx = value(x)
    const vy = value(y)
    if (vx === undefined || vx === '' || vy === undefined || vy === '') return c
    return desc ? -c : c
  })
}

// useSort keeps the column and direction; toggle a column: ascending first
// for text, descending first for the numbers given in numeric.
export function useSort<T>(rows: () => T[], columns: Record<string, (r: T) => SortValue>, first: string, firstDesc = false, numeric: string[] = []) {
  const key: Ref<string> = ref(first)
  const desc = ref(firstDesc)
  const sorted = computed(() => {
    const f = columns[key.value]
    return f ? sortRows(rows(), f, desc.value) : rows()
  })
  const toggle = (k: string) => {
    if (key.value === k) desc.value = !desc.value
    else {
      key.value = k
      desc.value = numeric.includes(k)
    }
  }
  return { key, desc, sorted, toggle }
}
