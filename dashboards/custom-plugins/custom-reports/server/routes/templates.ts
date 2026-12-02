import { schema } from '@osd/config-schema';

// Bare specifier, NOT a relative path across the directory boundary.
//
// Server code is emitted by tsc as plain CommonJS — unlike the browser bundle,
// nothing inlines it — so a `require('../../../custom-reports-core/...')`
// survives into the shipped JS and resolves outside the plugin directory. Only
// the plugin directory ships (shared-library siblings must not land under
// plugins/, or OSD's plugin list fails on the missing manifest), so that
// require cannot resolve at runtime: OSD dies at startup with
// `Cannot find module '../../../custom-reports-core/template/schema'`.
//
// The build compiles each shared library and copies it into every plugin's
// node_modules, so this resolves the ordinary way from inside the plugin.
// tsconfig.server.json maps the same specifier back to the library's source
// for typechecking.
//
// Deep path into the compiled output, NOT the package root: the library's
// index also re-exports its React components, so importing the root would
// pull React, @elastic/eui and the DOM-dependent rendering code into the
// server process. This module is deliberately dependency-free and DOM-free —
// keep the import narrow so that stays true.
import { validateTemplate } from 'custom-reports-core/dist/template/schema';

import { SAVED_OBJECT_TYPE } from '../saved_object_type';

// Server-side CRUD for report templates.
//
// WHY THESE ROUTES EXIST AT ALL: the client used to talk to OSD's generic
// saved-objects HTTP API directly, which accepts `attributes` as
// `recordOf(string, any)` and applies no per-type validation. The template
// validator (template/schema.ts) ran only in the browser, so every rule it
// enforces — including the inline-image-data-URL allow-list that keeps
// `javascript:`, external URLs and `data:image/svg+xml` out of an <img src> —
// could be bypassed by anyone able to reach that API with a session cookie:
// curl, another plugin, or a stored request from a different app.
//
// Routing writes through here instead, with the type registered `hidden: true`
// so OSD's generic API refuses it, puts the validator on the only reachable
// path. The same module validates on both sides, so the two cannot drift: the
// browser keeps its immediate feedback, and the server decides what is allowed
// to persist.
//
// `validate` below is the transport-shape check only (is this an object with a
// title and a sections array); validateTemplate is the semantic one. Both run:
// config-schema cannot express the per-section-type rules, and it rejects
// unknown top-level keys, which stops a field being smuggled past it.
const templateAttrsSchema = schema.object(
  {
    title: schema.string({ minLength: 1, maxLength: 1024 }),
    description: schema.maybe(schema.string({ maxLength: 4096 })),
    comparisonEnabled: schema.maybe(schema.boolean()),
    filterFields: schema.maybe(schema.arrayOf(schema.any(), { maxSize: 256 })),
    sections: schema.arrayOf(schema.any(), { maxSize: 512 }),
    style: schema.maybe(schema.object({}, { unknowns: 'allow' })),
    id: schema.maybe(schema.string({ maxLength: 256 })),
  },
  // A template is user-authored content of a fixed shape. Anything outside the
  // fields above is either a client bug or an attempt to store something the
  // validator does not inspect, and silently dropping it would hide both.
  { unknowns: 'forbid' }
);

const idParamsSchema = schema.object({
  id: schema.string({ minLength: 1, maxLength: 256 }),
});

// Reject before persisting, and say why. validateTemplate throws plain Errors
// with field-level messages ("sections[2].src must be an inline image data
// URL"), which are safe to return: they describe the request the caller just
// sent, never server state.
//
// The validated object is what gets stored — not the raw input — so the
// normalisation validateTemplate performs (dropping unknown section fields,
// defaulting widths) is part of what is persisted. `id` is carried by the
// saved object itself, so it is never written into the attributes.
function validatedAttributes(body: unknown): Record<string, unknown> {
  const { id: _ignored, ...attrs } = validateTemplate(body);
  return attrs as Record<string, unknown>;
}

export function defineTemplateRoutes(router: any) {
  router.get(
    { path: '/api/custom-reports/templates', validate: false },
    async (context: any, _request: any, response: any) => {
      const client = context.customReports.savedObjectsClient;
      const result = await client.find({ type: SAVED_OBJECT_TYPE, perPage: 100 });
      return response.ok({
        body: {
          templates: result.saved_objects.map((so: any) => ({ id: so.id, ...so.attributes })),
        },
      });
    }
  );

  router.post(
    { path: '/api/custom-reports/templates', validate: { body: templateAttrsSchema } },
    async (context: any, request: any, response: any) => {
      let attrs;
      try {
        attrs = validatedAttributes(request.body);
      } catch (e: any) {
        return response.badRequest({ body: e?.message ?? 'Invalid template' });
      }
      const client = context.customReports.savedObjectsClient;
      const so = await client.create(SAVED_OBJECT_TYPE, attrs);
      return response.ok({ body: { id: so.id, ...so.attributes } });
    }
  );

  router.put(
    {
      path: '/api/custom-reports/templates/{id}',
      validate: { params: idParamsSchema, body: templateAttrsSchema },
    },
    async (context: any, request: any, response: any) => {
      let attrs;
      try {
        attrs = validatedAttributes(request.body);
      } catch (e: any) {
        return response.badRequest({ body: e?.message ?? 'Invalid template' });
      }
      const client = context.customReports.savedObjectsClient;
      await client.update(SAVED_OBJECT_TYPE, request.params.id, attrs);
      const so = await client.get(SAVED_OBJECT_TYPE, request.params.id);
      return response.ok({ body: { id: so.id, ...so.attributes } });
    }
  );

  router.delete(
    { path: '/api/custom-reports/templates/{id}', validate: { params: idParamsSchema } },
    async (context: any, request: any, response: any) => {
      const client = context.customReports.savedObjectsClient;
      await client.delete(SAVED_OBJECT_TYPE, request.params.id);
      return response.ok({ body: { deleted: true } });
    }
  );
}
