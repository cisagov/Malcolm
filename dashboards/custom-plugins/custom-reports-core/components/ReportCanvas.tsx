import React, {useRef, useEffect, useState} from 'react';
import { EuiText } from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate, SectionWidth, SectionFilter, TimeRange } from '../types';
import { SectionRenderer } from './SectionRenderer';
import { formatDateMath, filterDisplay, computePageCuts, type PageCut } from '../utils';

interface Props {
  adapter: IPlatformAdapter;
  template: ReportTemplate;
  timeRange: TimeRange;
  filters?: SectionFilter[];
  onSectionClick?: (index: number) => void;
}

const D = {
  headerBg: '#07192e',
  footerBg: '#07192e',
  contentBg: '#ffffff',
  textColor: '#1a1b1f',
  accentColor: '#00bcd4',
  contentPadding: 20,
  sectionSpacing: 32,
};


function sectionSpan(width: SectionWidth | undefined): string {
  if (width === 'half') return 'span 3';
  if (width === 'third') return 'span 2';
  return 'span 6';
}

export const ReportCanvas = React.forwardRef<HTMLDivElement, Props>(
  ({ adapter, template, timeRange, filters = [], onSectionClick }, ref) => {
    const s = template.style ?? {};
    const headerBg = s.headerBg || D.headerBg;
    const footerBg = s.footerBg || D.footerBg;
    const contentBg = s.contentBg || D.contentBg;
    const textColor = s.textColor || D.textColor;
    const accent = s.accentColor || D.accentColor;
    const pad = s.contentPadding ?? D.contentPadding;
    const gap = s.sectionSpacing ?? D.sectionSpacing;
    const contentCls = useRef(`sr-canvas-${Math.random().toString(36).slice(2)}`).current;

    const canvasTextCss = `
      .${contentCls} .custom-reports__section--text,
      .${contentCls} .custom-reports__section--text * {
        color: ${textColor} !important;
      }
    `;

    const hoverCss = `
      .custom-reports__section-wrap { position: relative; }
      .custom-reports__jump-to-builder { opacity: 0; transition: opacity 0.15s; }
      .custom-reports__section-wrap:hover .custom-reports__jump-to-builder { opacity: 1; }
    `;

    //track page breaks in preview
    const contentDivRef = useRef<HTMLDivElement>(null);
    const [pageCuts, setPageCuts] = useState<PageCut[]>([]);

    useEffect(() => {
      const el = contentDivRef.current;
      if (!el) return;

      const recompute = () => {
        const containerRect = el.getBoundingClientRect();
        const pxPerMm = containerRect.width / 210; // A4 width in mm
        const pageHeightPx = 297 * pxPerMm;

        const markerPx = Array.from(el.querySelectorAll<HTMLElement>('[data-sr-pagebreak]'))
          .map((m) => m.getBoundingClientRect().top - containerRect.top)
          .filter((px) => px > 0 && px < el.scrollHeight)
          .sort((a, b) => a - b);

        const protectedRanges = Array.from(el.querySelectorAll<HTMLElement>('[data-sr-section-index]')).map((s) => {
          const r = s.getBoundingClientRect();
          const top = r.top - containerRect.top;
          return { top, bottom: top + r.height };
        });

        const headingTops = Array.from(el.querySelectorAll('h1, h2, h3'))
          .map((h) => h.getBoundingClientRect().top - containerRect.top)
          .sort((a, b) => a - b);


        const result = computePageCuts({
          totalHeight: el.scrollHeight,
          pageHeight: pageHeightPx,
          forcedBreaks: markerPx,
          protectedRanges,
          headingTops,
          headingProximity: 40 * pxPerMm,
        });
        setPageCuts(result);
      };

      recompute();
      const ro = new ResizeObserver(() => recompute());
      ro.observe(el);
      return () => ro.disconnect();
    }, [template.sections]);



    const now = new Date();
    const dateStr = now.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
    const timeStr = now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });

    return (
      <div ref={ref} style={{ fontFamily: 'Inter, system-ui, sans-serif', background: contentBg }}>

        {/* ── header ── */}
        <div style={{
          background: headerBg,
          padding: `${pad}px ${pad + 8}px ${pad - 4}px`,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-start',
          borderBottom: `3px solid ${accent}`,
        }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ color: accent, fontSize: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.12em', marginBottom: 6 }}>
              Security Report
            </div>
            <h1 style={{ color: '#ffffff', margin: 0, fontSize: 22, fontWeight: 700, lineHeight: 1.25 }}>
              {template.title}
            </h1>
            {template.description && (
              <p style={{ color: 'rgba(255,255,255,0.65)', margin: '7px 0 0', fontSize: 13, lineHeight: 1.5, whiteSpace: 'pre-line' }}>
                {template.description}
              </p>
            )}
          </div>
          <div style={{ textAlign: 'right', flexShrink: 0, marginLeft: 24, paddingTop: 2 }}>
            <div style={{ color: 'rgba(255,255,255,0.45)', fontSize: 10, textTransform: 'uppercase', letterSpacing: '0.08em' }}>Generated</div>
            <div style={{ color: '#ffffff', fontSize: 13, marginTop: 3 }}>{dateStr}</div>
            <div style={{ color: 'rgba(255,255,255,0.55)', fontSize: 11, marginTop: 1 }}>{timeStr}</div>
          </div>
        </div>

        {/* ── sections ── */}
        <div className={contentCls} ref={contentDivRef} style={{ padding: `${pad}px ${pad + 8}px`, position: 'relative' }}>
          <style>{canvasTextCss}{hoverCss}</style>

          {pageCuts.map((cut, i) =>
            i === 0 || cut.forced ? null : (
              <div
                key={i}
                data-sr-page-overlay="true"
                style={{ position: 'absolute', top: cut.position, left: 0, right: 0, pointerEvents: 'none' }}
              >
                <div style={{ borderTop: '2px dashed rgba(200,60,60,0.6)' }} />
                <span style={{
                  position: 'absolute', right: 8, top: -9, fontSize: 10,
                  color: 'rgba(200,60,60,0.85)', background: contentBg, padding: '0 4px',
                }}>
                  Page {i + 1}
                </span>
              </div>
            )
          )}

          {template.sections.length === 0 ? (
            <EuiText color="subdued" size="s" style={{ textAlign: 'center', padding: '40px 0' }}>
              <p>No sections in this template.</p>
            </EuiText>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap }}>
              {template.sections.map((section, i) => (
                <div
                  key={i}
                  data-sr-section-index={i}
                  className="custom-reports__section-wrap"
                  style={{ gridColumn: sectionSpan(section.width), minWidth: 0 }}
                >
                  {onSectionClick && (
                    <button
                      onClick={() => onSectionClick(i)}
                      className="custom-reports__jump-to-builder"
                      // Builder-only affordance: must not appear in the PDF.
                      // Observed in the export despite the opacity:0 hover CSS
                      // above, so that styling cannot be relied on to keep it
                      // out of a capture. Marked instead for the explicit hide
                      // pass in ExportButton — the same mechanism the pagebreak
                      // markers use, and the one that is actually verified.
                      data-sr-no-export="true"
                      style={{
                        position: 'absolute',
                        top: 6,
                        right: 6,
                        zIndex: 5,
                        background: 'rgba(0, 0, 0, 0.65)',
                        color: '#fff',
                        border: 'none',
                        borderRadius: 6,
                        padding: '6px 14px',
                        fontSize: 14,
                        cursor: 'pointer',
                      }}
                    >
                      Edit
                    </button>
                  )}
                  <SectionRenderer adapter={adapter} section={section} timeRange={timeRange} filters={filters ?? []} />
                </div>
              ))}
            </div>
          )}
        </div>
          {/* ── global time range banner ── */}
        <div style={{
          marginBottom: gap,
          padding: '8px 14px',
          background: `${accent}14`,
          borderLeft: `3px solid ${accent}`,
          borderRadius: 3,
          fontSize: 12,
          color: textColor,
        }}>
          <span style={{ opacity: 0.6, marginRight: 6 }}>This report was generated with time range:</span>
          <strong>{formatDateMath(timeRange.from)}</strong> – <strong>{formatDateMath(timeRange.to)}</strong>          
        </div>
        {/* ── active filter summary (shown in document when filters are applied) ── */}
        {filters.length > 0 && (
          <div style={{
            marginBottom: gap,
            padding: '8px 14px',
            background: `${accent}14`,
            borderLeft: `3px solid ${accent}`,
            borderRadius: 3,
            fontSize: 12,
            color: textColor,
          }}>
            <span style={{ opacity: 0.6, marginRight: 6 }}>This report was generated with filters:</span>
            <strong>{filters.map(filterDisplay).join(', ')}</strong>
          </div>
        )}        

        {/* ── footer ── */}
        <div style={{
          background: footerBg,
          borderTop: '1px solid rgba(255,255,255,0.1)',
          padding: `10px ${pad + 8}px`,
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
        }}>
          <span style={{ color: 'rgba(255,255,255,0.4)', fontSize: 10, textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Security Monitoring and Response Tools
          </span>
          <span style={{ color: 'rgba(255,255,255,0.4)', fontSize: 10 }}>
            {dateStr} · {timeStr}
          </span>
        </div>

      </div>
    );
  }
);

ReportCanvas.displayName = 'ReportCanvas';
