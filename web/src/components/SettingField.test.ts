import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, h, ref } from 'vue'
import SettingField from './SettingField.vue'
import type { Setting } from '@/api/gateway'

const limit: Setting = { key: 'SESSION_LIMIT', title: 'Sessions per user', section: 'network', kind: 'int', value: '3', set: false, default: '3', origin: 'default' }

describe('SettingField', () => {
  // A number input under v-model used to hand the form a number: the
  // field's trim() threw and the whole Settings page went blank.
  it('keeps a typed number a string', async () => {
    const model = ref('3')
    const host = defineComponent(() => () => h(SettingField, { s: limit, reset: false, modelValue: model.value, 'onUpdate:modelValue': (v: string) => (model.value = v) }))
    const w = mount(host)
    const input = w.get('input[type="number"]')
    await input.setValue('5')
    expect(model.value).toBe('5')
    expect(w.text()).toContain('Changed')
    await input.setValue('3')
    expect(w.text()).not.toContain('Changed')
  })
})
