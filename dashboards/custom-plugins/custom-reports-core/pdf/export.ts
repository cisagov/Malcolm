// Phase 2: replace with Puppeteer server-side rendering via POST /api/custom-reports/export
export async function exportToPdfClientSide(_canvas: HTMLElement): Promise<Blob> {
  throw new Error('Client-side PDF export not yet implemented — Phase 2');
}
