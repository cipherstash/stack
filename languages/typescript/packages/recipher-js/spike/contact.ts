// A spike, not for merging. One record type, and the visitor a code
// generator would write beside it.
import { type TextEq, textEqOf } from './texteq.ts'
import {
  type MapAccess,
  Refuse,
  sealedField,
  unsupported,
  type Visitor,
} from './transcode.ts'

/** One Contact row as a binding stores it. */
export interface EncryptedContact {
  email: TextEq
  notes: Uint8Array
}

class ContactVisitor extends Refuse<EncryptedContact> {
  override map(fields: MapAccess): EncryptedContact {
    let email: TextEq | undefined
    let notes: Uint8Array | undefined
    for (let name = fields.nextKey(); name !== undefined; name = fields.nextKey()) {
      if (name === 'email') email = fields.nextValue(textEqOf('users', 'email'))
      else if (name === 'notes') notes = fields.nextValue(sealedField)
      else unsupported()
    }
    if (email === undefined || notes === undefined) return unsupported()
    return { email, notes }
  }
}

/** Builds an `EncryptedContact` from one record of a ciphertext tree. */
export const contact: Visitor<EncryptedContact> = new ContactVisitor()
