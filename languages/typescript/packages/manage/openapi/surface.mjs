/**
 * The management surface: which operations of the two upstream OpenAPI
 * documents `@cipherstash/manage` exposes, and under what name.
 *
 * EVERY operation in `cts.json` and `zerokms.json` must appear here exactly
 * once, either in `include` or in `exclude` with a reason. `scripts/codegen.mjs`
 * fails when an operation is missing from both, and when an entry names an
 * operation the document no longer has. A new upstream endpoint therefore
 * stops the build until somebody decides whether it belongs in the SDK.
 *
 * `include` entries:
 *   group    the resource the method hangs off (`manage.keysets`)
 *   name     the method name (`manage.keysets.create`)
 *   summary  one line of documentation, used when the upstream document has
 *            none or has one written for the server's own source code
 *   readOnly true for an operation that changes nothing but is not a GET
 *            (ZeroKMS lists with POST). A GET is always read-only. The SDK
 *            retries a lost connection or a timeout only for read-only
 *            operations, so never set this on one that writes.
 */

const BROWSER =
  'Browser page of the device-login flow. It returns HTML or a redirect, and is driven by a person, not an SDK.'
const TOKEN =
  'Token issuance. @cipherstash/auth owns credential exchange and refresh; this SDK consumes the token it returns.'
const DATA_PLANE =
  'Encryption data plane. @cipherstash/stack calls it through the native client; it is not account management.'
const PROBE = 'Load balancer health probe.'

/** @type {Record<string, import('../scripts/lib/prepare-spec.mjs').ServiceSurface>} */
export const surface = {
  cts: {
    /** Name of the generated client, and of the file under src/generated. */
    client: 'Cts',
    include: {
      'GET /api/access-keys': { group: 'accessKeys', name: 'list' },
      'POST /api/access-keys': { group: 'accessKeys', name: 'create' },
      'PATCH /api/access-key': { group: 'accessKeys', name: 'update' },
      'DELETE /api/access-key': { group: 'accessKeys', name: 'delete' },

      'GET /api/actors': { group: 'actors', name: 'list' },
      'POST /api/actors': { group: 'actors', name: 'create' },
      'DELETE /api/actors/{actor_identifier}': {
        group: 'actors',
        name: 'delete',
      },

      'GET /api/devices': { group: 'devices', name: 'list' },
      'GET /api/devices/mine': { group: 'devices', name: 'listMine' },

      'GET /api/memberships': { group: 'memberships', name: 'list' },
      'POST /api/memberships': { group: 'memberships', name: 'create' },
      'DELETE /api/memberships/{membership_id}': {
        group: 'memberships',
        name: 'delete',
      },

      'GET /api/oidc/providers': { group: 'oidcProviders', name: 'list' },
      'POST /api/oidc/providers': { group: 'oidcProviders', name: 'create' },
      'DELETE /api/oidc/providers/{id}': {
        group: 'oidcProviders',
        name: 'delete',
      },

      'GET /api/regions': { group: 'regions', name: 'list' },

      'POST /api/workspaces': { group: 'workspaces', name: 'create' },
      'PATCH /api/workspaces/{workspace_id}': {
        group: 'workspaces',
        name: 'update',
      },
    },
    exclude: {
      'GET /health': PROBE,
      'GET /.well-known/jwks.json':
        'OIDC discovery document, read by token verifiers.',
      'GET /.well-known/openid-configuration':
        'OIDC discovery document, read by token verifiers.',
      'GET /activate': BROWSER,
      'POST /activate': BROWSER,
      'GET /oauth/callback': BROWSER,
      'GET /oauth/device/confirm/{user_code}': BROWSER,
      'POST /oauth/device/select-workspace': BROWSER,
      'GET /oauth/device/success': BROWSER,
      'POST /oauth/pkce/start': BROWSER,
      'GET /oauth/workspace/callback': BROWSER,
      'POST /oauth/device/code': TOKEN,
      'POST /oauth/device/token': TOKEN,
      'POST /oauth/token': TOKEN,
      'POST /api/authorise': TOKEN,
      'POST /api/federate': TOKEN,
      'PUT /api/workspaces/import':
        'Cross-region workspace migration. Only a CipherStash service principal may call it.',
    },
    /**
     * Replacement descriptions for schemas whose upstream text documents the
     * server's Rust type rather than the wire value.
     */
    schemaDescriptions: {
      WorkspaceId:
        'A workspace identifier: 16 base32 characters, for example `JBSWY3DPEHPK3PXP`.',
    },
  },

  zerokms: {
    client: 'ZeroKms',
    include: {
      'POST /create-keyset': {
        group: 'keysets',
        name: 'create',
        summary:
          'Create a keyset, optionally with a client that has access to it.',
      },
      'POST /list-keysets': {
        group: 'keysets',
        name: 'list',
        readOnly: true,
        summary: 'List the keysets in the workspace.',
      },
      'POST /modify-keyset': {
        group: 'keysets',
        name: 'modify',
        summary: 'Change the name or description of a keyset.',
      },
      'POST /enable-keyset': {
        group: 'keysets',
        name: 'enable',
        summary: 'Enable a disabled keyset.',
      },
      'POST /disable-keyset': {
        group: 'keysets',
        name: 'disable',
        summary:
          'Disable a keyset. Its data keys cannot be generated or retrieved until it is enabled again.',
      },
      'POST /grant-keyset': {
        group: 'keysets',
        name: 'grant',
        summary: 'Give a client access to a keyset.',
      },
      'POST /revoke-keyset': {
        group: 'keysets',
        name: 'revoke',
        summary: "Remove a client's access to a keyset.",
      },
      'POST /grant-device-keyset': {
        group: 'keysets',
        name: 'grantDevice',
        summary: "Give a device's client access to a keyset.",
      },
      'POST /revoke-device-keyset': {
        group: 'keysets',
        name: 'revokeDevice',
        summary: "Remove a device client's access to a keyset.",
      },

      'POST /create-client': {
        group: 'clients',
        name: 'create',
        summary:
          'Create a client. The client key in the response is shown once.',
      },
      'POST /list-clients': {
        group: 'clients',
        name: 'list',
        readOnly: true,
        summary:
          'List the clients in the workspace, or those with access to one keyset.',
      },
      'POST /delete-client': {
        group: 'clients',
        name: 'delete',
        summary: 'Delete a client.',
      },
      'POST /create-device-client': {
        group: 'clients',
        name: 'createDevice',
        summary:
          'Create the client of the device that is signed in. Needs a token with a device id.',
      },
      'POST /list-device-clients': {
        group: 'clients',
        name: 'listDevices',
        readOnly: true,
        summary: 'List the device clients in the workspace.',
      },
    },
    exclude: {
      'GET /health': PROBE,
      'POST /generate-data-key': DATA_PLANE,
      'POST /retrieve-data-key': DATA_PLANE,
      'POST /retrieve-data-key-fallible': DATA_PLANE,
      'POST /load-keyset': DATA_PLANE,
    },
    schemaDescriptions: {},
  },
}
