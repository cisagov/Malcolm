import React, { useEffect, useRef, useState } from 'react';
import { EuiMarkdownFormat, EuiText } from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportSection, SectionStyle, TermFilter, TimeRange } from '../types';

interface Props {
  adapter: IPlatformAdapter;
  section: ReportSection;
  timeRange: TimeRange;
  filters: TermFilter[];
}

// ── border helpers ─────────────────────────────────────────────────────────────

function borderCss(color: string, sides: SectionStyle['borderSides']): React.CSSProperties {
  const b = `3px solid ${color}`;
  switch (sides) {
    case 'right':      return { borderRight: b };
    case 'left-right': return { borderLeft: b, borderRight: b };
    case 'top':        return { borderTop: b };
    case 'bottom':     return { borderBottom: b };
    case 'all':        return { border: b, borderRadius: 4 };
    default:           return { borderLeft: b }; // 'left' or unset
  }
}

function sectionWrapStyle(s?: SectionStyle): React.CSSProperties {
  if (!s?.bg && !s?.borderColor) return {};
  return {
    background: s.bg,
    ...(s.borderColor ? borderCss(s.borderColor, s.borderSides) : {}),
    padding: '8px 12px',
    boxSizing: 'border-box',
  };
}

// ── font scoped CSS ────────────────────────────────────────────────────────────
// EUI sets font-family/size on element selectors (p, h1 …) which beats inherited
// values. Injecting a scoped <style> with a unique class overrides them reliably.

function buildScopedCss(cls: string, s: SectionStyle): string {
  const rules: string[] = [];
  if (s.fontFamily) {
    rules.push(`.${cls} * { font-family: ${s.fontFamily} !important; }`);
  }
  if (s.fontSize) {
    rules.push(`.${cls} { font-size: ${s.fontSize}px; }`);
    // Force headings to em-relative so they scale with the chosen base size
    rules.push(
      `.${cls} h1 { font-size: 2em !important; }`,
      `.${cls} h2 { font-size: 1.5em !important; }`,
      `.${cls} h3 { font-size: 1.25em !important; }`,
      `.${cls} h4, .${cls} h5, .${cls} h6 { font-size: 1.1em !important; }`,
    );
  }
  if (s.fontWeight) {
    rules.push(`.${cls} p, .${cls} li, .${cls} td, .${cls} blockquote { font-weight: ${s.fontWeight}; }`);
  }
  if (s.fontStyle) {
    rules.push(`.${cls} p, .${cls} li, .${cls} td, .${cls} blockquote { font-style: ${s.fontStyle}; }`);
  }
  return rules.join('\n');
}

// ── text section ──────────────────────────────────────────────────────────────

const TextSection: React.FC<{ section: Extract<ReportSection, { type: 'text' }> }> = ({ section }) => {
  // Stable random class — generated once per mount, never changes on re-render
  const cls = useRef(`sr-t-${Math.random().toString(36).slice(2)}`).current;
  const s = section.style;
  const scopedCss = s ? buildScopedCss(cls, s) : '';

  return (
    <div
      className={`smart-reports__section smart-reports__section--text ${cls}`}
      style={sectionWrapStyle(s)}
    >
      {scopedCss && <style>{scopedCss}</style>}
      <EuiMarkdownFormat>{section.content}</EuiMarkdownFormat>
    </div>
  );
};

// ── main renderer ─────────────────────────────────────────────────────────────

export const SectionRenderer: React.FC<Props> = ({ adapter, section, timeRange, filters }) => {
  if (section.type === 'text') return <TextSection section={section} />;
  return <VizSection adapter={adapter} section={section} timeRange={timeRange} filters={filters} />;
};

// ── viz section ───────────────────────────────────────────────────────────────

interface VizProps {
  adapter: IPlatformAdapter;
  section: Extract<ReportSection, { type: 'visualization' }>;
  timeRange: TimeRange;
  filters: TermFilter[];
}

const VizSection: React.FC<VizProps> = ({ adapter, section, timeRange, filters }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [error, setError] = useState<string | null>(null);
  // For showAllRows: start with a generous height so OSD has room to render all rows,
  // then measure the actual scrollHeight after the reload() settles and snap to it.
  const initialHeight = section.showAllRows ? Math.max(section.height, 800) : section.height;
  const [outerHeight, setOuterHeight] = useState(initialHeight);
  const filtersKey = filters.map((f) => `${f.field}:${f.value}`).join('|');

  // Reset height when section identity changes
  useEffect(() => {
    setOuterHeight(section.showAllRows ? Math.max(section.height, 800) : section.height);
  }, [section.savedObjectId, section.showAllRows, section.height]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    setError(null);

    // Destroy any prior embeddable before creating a new one
    const prior = (el as any).__smart_embeddable__;
    if (prior?.destroy) prior.destroy();
    delete (el as any).__smart_embeddable__;

    adapter
      .renderVisualization(section.savedObjectId, el, timeRange, filters, section.showAllRows)
      .then(() => {
        requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
        if (section.showAllRows) {
          // Poll for the EuiDataGrid virtualized height to appear and stabilize.
          // A fixed timeout works for individual toggles but fails for bulk expand
          // where N parallel reload() calls compete for cluster resources and some
          // finish after 900ms. Poll every 250ms up to ~5s before falling back.
          let polls = 0;
          const MAX_POLLS = 20; // 20 × 250ms = 5s ceiling

          const measureHeight = () => {
            const el = containerRef.current;
            if (!el) return;

            // PRIMARY: EuiDataGrid virtualized grids store the total row height as
            // an inline style on .euiDataGrid__virtualized. React-window sets this
            // atomically when it receives its data, so a non-zero value is final.
            const vGrid = el.querySelector('.euiDataGrid__virtualized') as HTMLElement | null;
            if (vGrid && vGrid.style.height) {
              const gridH = parseFloat(vGrid.style.height);
              const controls = el.querySelector('.euiDataGrid__controls') as HTMLElement | null;
              const pagination = el.querySelector('.euiDataGrid__pagination') as HTMLElement | null;
              const total = (controls?.offsetHeight ?? 44) + gridH + (pagination?.offsetHeight ?? 40) + 24;
              if (total > 0) { setOuterHeight(Math.ceil(total)); return; }
            }

            // SECONDARY: legacy OSD table (vis_type_table uses a plain HTML <table>,
            // not EuiDataGrid). Our CSS sets .visWrapper { height: auto !important }
            // so its offsetHeight reflects actual content height regardless of the
            // OSD framework wrapper's inline overflow:hidden clipping.
            // Only act once content has grown beyond the configured section height,
            // which confirms data has loaded and the table is overflowing.
            const visWrapper =
              el.querySelector<HTMLElement>('.visWrapper') ??
              el.querySelector<HTMLElement>('[class*="visWrapper"]');
            if (visWrapper && visWrapper.offsetHeight > section.height) {
              // Walk classless OSD framework wrapper divs (inline style="overflow:hidden")
              // and override via JS — class-based CSS !important cannot target classless
              // elements with inline styles.
              let wrapEl = el.firstElementChild as HTMLElement | null;
              while (wrapEl && !wrapEl.className) {
                wrapEl.style.overflow = 'visible';
                wrapEl.style.height = 'auto';
                wrapEl = wrapEl.firstElementChild as HTMLElement | null;
              }
              setOuterHeight(visWrapper.offsetHeight + 32);
              return;
            }

            // Not ready yet — retry until the poll ceiling
            if (polls < MAX_POLLS) {
              polls++;
              setTimeout(measureHeight, 250);
              return;
            }

            // FALLBACK: tallest absolutely-positioned child's bottom edge
            let maxBottom = 0;
            el.querySelectorAll<HTMLElement>('[style*="position: absolute"]').forEach((child) => {
              const bottom = child.offsetTop + child.offsetHeight;
              if (bottom > maxBottom) maxBottom = bottom;
            });
            if (maxBottom > 0) { setOuterHeight(maxBottom + 48); return; }

            // LAST RESORT: scrollHeight (works for non-virtualized tables)
            const h = el.scrollHeight;
            if (h > 0) setOuterHeight(h + 8);
          };

          setTimeout(measureHeight, 500); // initial delay for first render pass
        }
      })
      .catch((err: Error) => setError(err.message || String(err)));

    return () => {
      const emb = (el as any).__smart_embeddable__;
      if (emb?.destroy) emb.destroy();
      delete (el as any).__smart_embeddable__;
    };
  }, [section.savedObjectId, section.showAllRows, timeRange.from, timeRange.to, filtersKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const wrap = sectionWrapStyle(section.style);
  const hasSectionStyle = !!section.style?.bg || !!section.style?.borderColor;

  return (
    <div
      className="smart-reports__section smart-reports__section--viz"
      style={{ marginBottom: '1.5rem', ...wrap }}
    >
      {section.title && (
        <strong style={{ display: 'block', marginBottom: 6 }}>{section.title}</strong>
      )}
      <div style={{
        position: 'relative',
        height: outerHeight,
        overflow: section.showAllRows ? 'visible' : 'hidden',
        margin: hasSectionStyle ? '0 -12px' : 0,
      }}>
        <div
          ref={containerRef}
          style={{ position: 'absolute', inset: 0, overflow: section.showAllRows ? 'visible' : 'hidden', display: 'flex', flexDirection: 'column' }}
        />
        {error && (
          <div
            style={{
              position: 'absolute', inset: 0,
              display: 'flex', flexDirection: 'column',
              alignItems: 'center', justifyContent: 'center',
              background: 'rgba(26,27,31,0.88)', borderRadius: 4,
              padding: 16, textAlign: 'center',
            }}
          >
            <EuiText color="subdued" size="s">
              <p><strong>Could not load visualization</strong></p>
              <p style={{ fontSize: 11, opacity: 0.7, marginTop: 4 }}>{error}</p>
            </EuiText>
          </div>
        )}
      </div>
    </div>
  );
};
