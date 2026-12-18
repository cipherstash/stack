/**
 * SDK-free codecs used in pack-meta (`cipherstashPackMeta.types.codecTypes
 * .codecDescriptors`). Pack-meta consumers only read codec *metadata*
 * (`codecId`, `dataType`, `traits`, `renderOutputType`) at contract emit
 * and migration planning time; they never convert a value.
 *
 * The SDK-bound runtime codecs live in `../v3/codec-runtime-v3`; they are
 * resolved through the runtime descriptor's `codecDescriptors` instead of
 * through the pack-meta set here.
 *
 * Keeping the SDK-free metadata in its own module, and *not* importing the
 * runtime envelope classes, preserves the control vs runtime split.
 * Control-plane consumers (`exports/control.ts`, `exports/pack.ts`) pull
 * this file but never touch the envelope, the SDK interface, or the
 * bulk-encrypt middleware. The bundling-isolation test pins this property
 * by checking that the control entry's chunk graph does not transitively
 * load an envelope module.
 *
 * Every conversion throws with a clear hint, so wiring the metadata codec
 * into a real runtime path by accident surfaces immediately.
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
 * `types.codecTypes.codecDescriptors` set. DERIVED from the catalog (never
 * hand-listed) so pack-meta can never drift from what the runtime
 * registers. */
export const cipherstashV3CodecDescriptors: readonly CipherstashV3CodecDescriptor[] =
  [...V3_DOMAIN_META_BY_CODEC_ID.entries()].map(
    ([codecId, meta]) =>
      new CipherstashV3CodecDescriptor(
        codecId,
        meta,
        (descriptor) => new CipherstashCodecMetadata(descriptor),
      ),
  )
