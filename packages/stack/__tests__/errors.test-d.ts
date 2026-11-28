import { describe, expectTypeOf, it } from 'vitest'
import type { EncryptionError, StackError } from '@/errors'

describe('StackError', () => {
  it('carries the originating error on every member, as EncryptionError does', () => {
    expectTypeOf<EncryptionError['error']>().toEqualTypeOf<Error>()
    expectTypeOf<StackError['error']>().toEqualTypeOf<Error>()
  })
})
