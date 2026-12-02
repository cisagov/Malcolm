import { schema } from '@osd/config-schema';

// Bare specifier, not a relative path, and the deep compiled path, not the
// package root. Both matter:
//
// tsc emits server code as plain CommonJS and never rewrites specifiers, so a
// relative require across the directory boundary survives into the shipped JS
// and resolves to nothing at runtime — only the plugin directory ships. OSD
// then dies at startup with `Cannot find module`. The build copies each
// compiled shared library into the plugin's node_modules instead.
//
// The library's index re-exports its React components, so requiring the root
// would pull React and @elastic/eui into the server process.
import { validateTemplate } from 'custom-reports-core/dist/template/schema';

import { SAVED_OBJECT_TYPE } from '../saved_object_type';

// These routes exist so template writes are validated. The client used to call
// OSD's generic saved-objects API, which takes attributes as
// recordOf(string, any) with no per-type validation, so the browser-only
// validator could be skipped by anything holding a session cookie. Paired with
// the hidden: true registration in ../plugin.ts, this is the only reachable
// write path, and it runs the same validator module the browser does.
//
// Two checks, both needed: this schema is the transport shape, validateTemplate
// is the semantics config-schema cannot express.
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
  // Rejected rather than stripped: an unknown field is either a client bug or
  // an attempt to store something the validator does not inspect, and dropping
  // it silently would hide both.
  { unknowns: 'forbid' }
);

const idParamsSchema = schema.object({
  id: schema.string({ minLength: 1, maxLength: 256 }),
});

// Returns the validated object, not the raw input, so validateTemplate's
// normalisation is what gets persisted. Its error messages are field-level
// ("sections[2].src must be an inline image data URL") and safe to return to
// the caller — they describe the request just sent, never server state.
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
