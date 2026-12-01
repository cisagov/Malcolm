export function defineRoutes(router: any) {
  router.post(
    {
      path: '/api/custom-reports/export',
      validate: false,
    },
    async (_context: any, _request: any, response: any) => {
      // Phase 2: Puppeteer headless render → page.pdf({ format: 'A4' })
      return response.notImplemented({ body: 'PDF export not yet implemented — Phase 2' });
    }
  );
}
