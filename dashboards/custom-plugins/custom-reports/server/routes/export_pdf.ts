import { schema } from '@osd/config-schema';

// Not implemented: the client renders its own PDF (html2canvas + jsPDF). This
// is the seam for doing it server-side.
//
// The schema is declared even though the handler ignores the body, so whoever
// implements this inherits a closed door: resolve the template server-side from
// templateId, and never accept a URL or markup to render. A headless renderer
// handed an attacker-supplied URL is an SSRF — it will fetch cloud instance
// metadata or an internal service. schema.object rejects unknown keys, so a
// `url` or `html` field cannot be added without touching this.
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
