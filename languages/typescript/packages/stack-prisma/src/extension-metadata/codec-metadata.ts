/**
 * SDK-free codecs used in pack-meta
 * (`cipherstashPackMeta.types.codecTypes.codecDescriptors`). Pack-meta
 * consumers only read codec metadata (`codecId`, `dataType`, `traits`,
 * `renderOutputType`), at contract emit and migration planning time.
 * Those consumers never convert a value.
 *
 * The SDK-bound runtime codecs are in `../v3/codec-runtime-v3`. Those
 * codecs are resolved through the runtime descriptor's `codecDescriptors`,
 * not through the pack-meta set here.
 *
 * This module contains only the SDK-free metadata and does not import the
 * runtime envelope classes. That keeps the control plane separate from the
 * runtime. Control-plane consumers (`exports/control.ts`,
 * `exports/pack.ts`) import this file, but never load the envelope, the SDK
 * interface, or the bulk-encrypt middleware. The bundling-isolation test
 * checks that the control entry's chunk graph does not load an envelope
 * module through any chain of imports.
 *
 * Every conversion throws with a clear hint. So if the metadata codec is
 * used in a real runtime path by accident, the mistake shows immediately.
 */

import {
  CodecImpl,
  type CodecTrait,
  type DataTypeValue,
} from '@prisma/orm-framework/components/codec'
import { V3_DOMAIN_META_BY_CODEC_ID } from '../v3/catalog'
import { CipherstashV3CodecDescriptor } from './codec-descriptor'
import { v3DataTypeForCodecId } from './data-types'

function metadataOnly(method: string): never {
  throw new Error(
    `cipherstash codec: ${method} called on the pack-meta metadata codec. ` +
      'Construct a runtime descriptor via `createCipherstashV3RuntimeDescriptor({ sdk })` and use that instead.',
  )
}

class CipherstashCodecMetadata extends CodecImpl<
  string,
  readonly CodecTrait[],
  unknown,
  unknown
> {
  constructor(descriptor: CipherstashV3CodecDescriptor) {
    super(descriptor, v3DataTypeForCodecId(descriptor.codecId))
  }

  async toWire(): Promise<unknown> {
    return metadataOnly('toWire')
  }

  async fromWire(): Promise<unknown> {
    return metadataOnly('fromWire')
  }

  // The planner and the contract builders do reach these two, for a literal
  // default on an encrypted column. The data type refuses every stored
  // value, with an error that says what to do instead.
  toDataTypeValue(): DataTypeValue {
    return this.dataTypeValueOf(null)
  }

  fromDataTypeValue(): unknown {
    return metadataOnly('fromDataTypeValue')
  }
}

/** All 40 v3 SDK-free target descriptors, in catalog order: the pack-meta
 * `types.codecTypes.codecDescriptors` set. The set is derived from the
 * catalog, never listed by hand, so pack-meta cannot differ from what the
 * runtime registers. */
export const cipherstashV3CodecDescriptors: readonly CipherstashV3CodecDescriptor[] =
  [...V3_DOMAIN_META_BY_CODEC_ID.entries()].map(
    ([codecId, meta]) =>
      new CipherstashV3CodecDescriptor(
        codecId,
        meta,
        (descriptor) => new CipherstashCodecMetadata(descriptor),
      ),
  )
