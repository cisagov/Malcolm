import { useMemo } from 'react';
import type { SectionFilter, ReportSection } from './types';

export function formatDateMath(expr: string): string {
  const now = new Date();
  if (expr === 'now') {
    return now.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
  }
  const m = expr.match(/^now-(\d+)([smhdwMy])(\/[smhdwMy])?$/);
  if (m) {
    const [, amountStr, unit] = m;
    const amount = parseInt(amountStr, 10);
    const unitLabel: Record<string, string> = {
      s: 'second', m: 'minute', h: 'hour', d: 'day', w: 'week', M: 'month', y: 'year',
    };
    const label = unitLabel[unit] ?? unit;
    return `${amount} ${label}${amount === 1 ? '' : 's'} ago`;
  }
  return expr;
}

export function filterDisplay(f: SectionFilter): string {
  switch (f.type) {
    case 'term': return `${f.field}=${f.value}`;
    case 'range': return `${f.field}: ${f.min ?? '…'}–${f.max ?? '…'}`;
    case 'date_range': return `${f.field}: ${f.from ?? '…'}–${f.to ?? '…'}`;
  }
}

// Groups sections into visual rows the same way the builder lays them out
// side-by-side. Used by ReportCanvas so the exporter can treat a full row
// (e.g. two half-width visualizations) as one unbreakable unit.
export function computeRowGroups(sections: ReportSection[]): number[][] {
  if (sections.length === 0) return [];
  const colW = (s: ReportSection) => (s.width === 'half' ? 3 : s.width === 'third' ? 2 : 6);
  const groups: number[][] = [];
  let g: number[] = [0];
  let used = colW(sections[0]);
  for (let i = 1; i < sections.length; i++) {
    const w = colW(sections[i]);
    if (used + w <= 6) { g.push(i); used += w; }
    else { groups.push(g); g = [i]; used = w; }
  }
  groups.push(g);
  return groups;
}

// Page break work
export interface PageCutRange { top: number; bottom: number; }
export interface PageCut { position: number; forced: boolean; }

export interface PageCutInputs {
  totalHeight: number;
  pageHeight: number;
  forcedBreaks: number[];        // sorted ascending
  protectedRanges: PageCutRange[]; // e.g. sections — avoided unless taller than one page
  headingTops: number[];          // sorted ascending
  headingProximity: number;
  eps?: number;
}

// Same units in, same units out — caller passes mm (export) or px (live preview).
export function computePageCuts({
  totalHeight, pageHeight, forcedBreaks, protectedRanges, headingTops, headingProximity, eps = 0.5,
}: PageCutInputs): PageCut[] {
  const cuts: PageCut[] = [{ position: 0, forced: false }];
  let cur = 0;
  while (cur < totalHeight - eps) {
    const natural = Math.min(cur + pageHeight, totalHeight);
    const forced = forcedBreaks.find((b) => b > cur + eps && b < natural - eps);
    let cutAt = forced !== undefined ? forced : natural;
    if (forced === undefined) {
      const intersecting = protectedRanges.find((r) => r.top < cutAt - eps && r.bottom > cutAt + eps);
      if (intersecting && intersecting.top > cur + eps && intersecting.bottom - intersecting.top <= pageHeight) {
        cutAt = intersecting.top;
        const nearestHeadingAbove = headingTops.filter((h) => h < cutAt - eps && h > cur + eps).pop();
        if (nearestHeadingAbove !== undefined && cutAt - nearestHeadingAbove < headingProximity) {
          cutAt = nearestHeadingAbove;
        }
      }
    }
    cuts.push({ position: cutAt, forced: forced !== undefined });
    cur = cutAt;
  }
  return cuts;
}

export function useOsdDarkMode(): boolean {
  return useMemo(() => detectDarkMode(), []);
}

function detectDarkMode(): boolean {
  return Array.from(document.styleSheets).some((s) => {
    try {
      return !!s.href && /dark/i.test(s.href);
    } catch {
      return false; // cross-origin stylesheets can throw on .href access in some browsers
    }
  });
}