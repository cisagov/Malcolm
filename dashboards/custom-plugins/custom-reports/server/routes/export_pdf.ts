import { schema } from '@osd/config-schema';

// Server-side PDF export is not implemented yet; the client renders its own PDF
// via html2canvas + jsPDF. This route exists as the Phase 2 seam.
//
// The body schema is declared now, and deliberately, even though the handler
// ignores it. `validate: false` would accept arbitrary unvalidated input the
// moment Phase 2 starts reading the body, and that is precisely the shape of a
// server-side request forgery: a headless renderer handed an attacker-supplied
// URL will happily fetch cloud instance metadata or an internal service.
//
// So Phase 2 inherits a closed door rather than an open one:
//   - `templateId` must be a saved-object id, not a URL or markup. Resolve the
//     template server-side from this id. Never accept a URL or an HTML/CSS blob
//     to render; if that ever seems necessary, it needs its own threat review
//     and an allow-list, not a looser schema.
//   - unknowns are rejected (schema.object defaults to disallowing them), so a
//     future `url` or `html` field cannot be smuggled past this.
const exportBodySchema = schema.object({
  templateId: schema.string({ minLength: 1, maxLength: 256 }),
});

export function defineRoutes(router: any) {
  router.post(
    {
      path: '/api/custom-reports/export',
      validate: { body: exportBodySchema },
    },
    async (_context: any, _request: any, response: any) => {
      return response.notImplemented({ body: 'PDF export not yet implemented — Phase 2' });
    }
  );
}
