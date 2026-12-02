import React, { useState } from 'react';
import { EuiButton, EuiText } from '@elastic/eui';

import { computePageCuts } from '../utils';

interface Props {
  templateTitle: string;
  getContainer: () => HTMLElement | null;
}

// Lower than the original 2 — noticeably smaller output, still crisp enough for print.
// Bump back to 2 if text legibility suffers on dense visualizations.
const CAPTURE_SCALE = 2.5;
// JPEG at this quality is visually near-lossless for screenshot-style content
// (text on solid backgrounds) but is typically 10-20x smaller than PNG, which
// is almost entirely what was driving the previous ~200MB output.
const JPEG_QUALITY = 0.9;

export const ExportButton: React.FC<Props> = ({ templateTitle, getContainer }) => {
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleExport = async () => {
    const container = getContainer();
    if (!container) return;

    setExporting(true);
    setError(null);

    // Page-break markers are visible in the live preview (dashed line, for the
    // builder's benefit) but shouldn't appear in the exported PDF. Measure
    // their position first, then hide them via visibility (not display, so
    // layout doesn't reflow and every other measurement stays valid).
    const pagebreakMarkers = Array.from(container.querySelectorAll<HTMLElement>('[data-sr-pagebreak]'));
    const overlayEls = Array.from(container.querySelectorAll<HTMLElement>('[data-sr-page-overlay]'));
    // Editing affordances (the per-section "Edit" button) are marked
    // data-sr-no-export rather than relying on their hover styling, which was
    // observed not to keep them out of the capture: a control that is
    // invisible on screen can still be painted into the PDF. Anything that
    // exists only for the builder belongs in this selector.
    const noExportEls = Array.from(container.querySelectorAll<HTMLElement>('[data-sr-no-export]'));
    const elementsToHide = [...pagebreakMarkers, ...overlayEls, ...noExportEls];
    const containerTop = container.getBoundingClientRect().top;
    const breakOffsetsCssPx = pagebreakMarkers.map((m) => m.getBoundingClientRect().top - containerTop);
    const prevVisibility = elementsToHide.map((m) => m.style.visibility);
    elementsToHide.forEach((m) => { m.style.visibility = 'hidden'; });

    try {
      const html2canvas = (await import('html2canvas')).default;
      const { jsPDF } = await import('jspdf');

      const canvas = await html2canvas(container, {
        scale: CAPTURE_SCALE,
        useCORS: true,
        logging: false,
        backgroundColor: '#ffffff',
      });

      const pdf = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4', compress: true });

      const pageWidth = pdf.internal.pageSize.getWidth();
      const pageHeight = pdf.internal.pageSize.getHeight();
      const imgWidthMm = pageWidth;
      const imgHeightMm = (canvas.height * imgWidthMm) / canvas.width;
      const pxToMm = imgWidthMm / canvas.width; // canvas px (post-scale) → mm
      const pxPerMm = canvas.width / imgWidthMm; // inverse, used for slicing below

      // Convert measured marker offsets (CSS px, pre-capture) into the same
      // mm coordinate space as imgHeightMm/pageHeight below.
      const forcedBreaksMm = breakOffsetsCssPx
        .map((px) => px * CAPTURE_SCALE * pxToMm)
        .filter((mm) => mm > 0 && mm < imgHeightMm)
        .sort((a, b) => a - b);

      //pagebreak on export to prevent cutting off images.
      const sectionEls = Array.from(container.querySelectorAll<HTMLElement>('[data-sr-section-index]'));
      const sectionRangesMm = sectionEls.map((el) => {
        const rect = el.getBoundingClientRect();
        const topPx = rect.top - containerTop;
        return {
          topMm: topPx * CAPTURE_SCALE * pxToMm,
          bottomMm: (topPx + rect.height) * CAPTURE_SCALE * pxToMm,
        };
      });

      //attempt to ensure we keep headings with images
      const headingEls = Array.from(container.querySelectorAll('h1, h2, h3'));
      const headingTopsMm = headingEls
        .map((h) => {
          const rect = h.getBoundingClientRect();
          const topPx = rect.top - containerTop;
          return topPx * CAPTURE_SCALE * pxToMm;
        })
        .sort((a, b) => a - b);

      const images = Array.from(container.querySelectorAll('img'));
      await Promise.all(
        images.map((img) =>
          img.complete
            ? Promise.resolve()
            : new Promise<void>((resolve) => {
                img.onload = () => resolve();
                img.onerror = () => resolve();
              })
        )
      );
      // Build page-boundary cut points. Normally advance one full page at a
      // time; if a forced break falls before the next natural page boundary,
      // cut there instead — that page ends early (blank space below) and the
      // next page starts fresh right at the break.
      const EPS = 0.5; // mm — guards against an infinite loop from a near-zero final slice

      // A heading sitting immediately above content that's about to move to the
      // next page should move with it — otherwise the heading is orphaned alone
      // at the bottom of the previous page. This is a proximity heuristic (no
      // access to markdown structure here, just rendered positions): if a heading
      // ends close enough to where we're about to cut, we assume it belongs to
      // what follows and pull the cut back to include it.
      const HEADING_PROXIMITY_MM = 40; // generous allowance for a heading + its margin/spacing

      const pageCuts = computePageCuts({
        totalHeight: imgHeightMm,
        pageHeight,
        forcedBreaks: forcedBreaksMm,
        protectedRanges: sectionRangesMm.map((r) => ({ top: r.topMm, bottom: r.bottomMm })),
        headingTops: headingTopsMm,
        headingProximity: HEADING_PROXIMITY_MM,
        eps: EPS,
      });
      const cuts = pageCuts.map((c) => c.position);

      // IMPORTANT: each page must show only its own slice [cuts[i], cuts[i+1]),
      // not a full pageHeight-tall window starting at cuts[i]. Repositioning
      // one full-height image per page (the old approach) always reveals a
      // full page's worth of content regardless of where the *next* cut is,
      // which caused forced-break pages to silently overlap/duplicate content
      // with the following page instead of ending early with blank space.
      // Cropping a fresh canvas per page avoids that: a short slice is
      // genuinely short, leaving real blank space below it on that page.
      const cutsPx = cuts.map((mm) => Math.round(mm * pxPerMm));

      for (let i = 0; i < cutsPx.length - 1; i++) {
        const startPx = cutsPx[i];
        const endPx = cutsPx[i + 1];
        const sliceHeightPx = endPx - startPx;
        if (sliceHeightPx <= 0) continue;

        const pageCanvas = document.createElement('canvas');
        pageCanvas.width = canvas.width;
        pageCanvas.height = sliceHeightPx;
        const ctx = pageCanvas.getContext('2d');
        if (!ctx) continue;
        ctx.drawImage(canvas, 0, startPx, canvas.width, sliceHeightPx, 0, 0, canvas.width, sliceHeightPx);

        const sliceData = pageCanvas.toDataURL('image/jpeg', JPEG_QUALITY);
        const sliceHeightMm = sliceHeightPx / pxPerMm;

        if (i > 0) pdf.addPage();
        pdf.addImage(sliceData, 'JPEG', 0, 0, imgWidthMm, sliceHeightMm);
      }

      pdf.save(`${templateTitle}.pdf`);
    } catch (e: any) {
      setError(e.message || String(e));
    } finally {
      elementsToHide.forEach((m, i) => { m.style.visibility = prevVisibility[i]; });
      setExporting(false);
    }
  };

  return (
    <div>
      <EuiButton
        size="s"
        iconType="exportAction"
        isLoading={exporting}
        onClick={handleExport}
        disabled={exporting}
      >
        Export PDF
      </EuiButton>
      {error && (
        <EuiText size="xs" color="danger" style={{ marginTop: 4 }}>
          <p>{error}</p>
        </EuiText>
      )}
    </div>
  );
};