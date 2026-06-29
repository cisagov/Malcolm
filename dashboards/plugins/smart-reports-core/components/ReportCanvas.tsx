import React from 'react';
import { EuiText } from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate, SectionWidth, TermFilter, TimeRange } from '../types';
import { SectionRenderer } from './SectionRenderer';

interface Props {
  adapter: IPlatformAdapter;
  template: ReportTemplate;
  timeRange: TimeRange;
  filters?: TermFilter[];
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
  ({ adapter, template, timeRange, filters = [] }, ref) => {
    const s = template.style ?? {};
    const headerBg = s.headerBg || D.headerBg;
    const footerBg = s.footerBg || D.footerBg;
    const contentBg = s.contentBg || D.contentBg;
    const textColor = s.textColor || D.textColor;
    const accent = s.accentColor || D.accentColor;
    const pad = s.contentPadding ?? D.contentPadding;
    const gap = s.sectionSpacing ?? D.sectionSpacing;

    const now = new Date();
    const dateStr = now.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
    const timeStr = now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });

    return (
      <div ref={ref} style={{ fontFamily: 'Inter, system-ui, sans-serif', overflow: 'hidden', background: contentBg }}>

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
              <p style={{ color: 'rgba(255,255,255,0.65)', margin: '7px 0 0', fontSize: 13, lineHeight: 1.5 }}>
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
        <div style={{ padding: `${pad}px ${pad + 8}px`, color: textColor }}>
          {template.sections.length === 0 ? (
            <EuiText color="subdued" size="s" style={{ textAlign: 'center', padding: '40px 0' }}>
              <p>No sections in this template.</p>
            </EuiText>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, 1fr)', gap }}>
              {template.sections.map((section, i) => (
                <div key={i} style={{ gridColumn: sectionSpan(section.width), minWidth: 0 }}>
                  <SectionRenderer adapter={adapter} section={section} timeRange={timeRange} filters={filters} />
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ── active filter summary (shown in document when filters are applied) ── */}
        {filters.length > 0 && (
          <div style={{
            margin: `0 ${pad + 8}px ${pad}px`,
            padding: '10px 14px',
            background: `${accent}14`,
            borderLeft: `3px solid ${accent}`,
            borderRadius: 3,
          }}>
            <div style={{ color: accent, fontSize: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 6 }}>
              Applied Filters
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 16px' }}>
              {filters.map((f, i) => {
                const ff = template.filterFields.find((x) => x.field === f.field);
                return (
                  <span key={i} style={{ color: 'rgba(255,255,255,0.85)', fontSize: 12 }}>
                    <span style={{ color: 'rgba(255,255,255,0.45)', marginRight: 4 }}>{ff?.label || f.field}:</span>
                    {f.value}
                  </span>
                );
              })}
            </div>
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
