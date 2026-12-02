import React, { useEffect, useImperativeHandle, useRef, useState } from 'react';
import {
  EuiButtonEmpty,
  EuiButtonGroup,
  EuiButtonIcon,
  EuiBadge,
  EuiCallOut,
  EuiColorPicker,
  EuiComboBox,
  EuiFieldText,
  EuiFieldNumber,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiPanel,
  EuiSelect,
  EuiSpacer,
  EuiText,
  EuiTextArea,
  EuiButton,
  EuiAccordion,
  EuiSuperDatePicker
} from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { BorderSides, FilterField, ReportSection, ReportTemplate, ReportStyle, SectionFilter, SectionStyle, SectionWidth, DataViewLike
 } from '../types';
import { validateTemplate } from '../template/schema';
import { VizPicker } from './VizPicker';

// ── helpers ────────────────────────────────────────────────────────────────────

function computeRowGroups(sections: ReportSection[]): number[][] {
  if (sections.length === 0) return [];
  const colW = (s: ReportSection) => (s.width === 'half' ? 3 : s.width === 'third' ? 2 : 6);
  const groups: number[][] = [];
  let g: number[] = [0];
  let used = colW(sections[0]);
  for (let i = 1; i < sections.length; i++) {
    const w = colW(sections[i]);
    if (used + w <= 6) {
      g.push(i);
      used += w;
    } else {
      groups.push(g);
      g = [i];
      used = w;
    }
  }
  groups.push(g);
  return groups;
}

function widthForCount(n: number): SectionWidth | undefined {
  if (n === 2) return 'half';
  if (n >= 3) return 'third';
  return undefined;
}

// Inserting a full-width section mid-list can strand a half/third-width
// section that loses its row partner. Reset any now-solo half/third section
// back to full width so it doesn't render with unexplained empty space.
function rebalanceOrphans(sections: ReportSection[]): ReportSection[] {
  const groups = computeRowGroups(sections);
  const result = [...sections];
  groups.forEach((group) => {
    if (group.length === 1) {
      const idx = group[0];
      if (result[idx].width === 'half' || result[idx].width === 'third') {
        result[idx] = { ...result[idx], width: undefined };
      }
    }
  });
  return result;
}

const MAX_IMAGE_DIMENSION = 1600;
const MAX_SOURCE_FILE_BYTES = 15 * 1024 * 1024;

function downscaleImage(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    if (file.size > MAX_SOURCE_FILE_BYTES) {
      reject(new Error('Image is too large (max 15MB). Please use a smaller file.'));
      return;
    }
    const img = new Image();
    const reader = new FileReader();
    reader.onload = () => {
      img.onload = () => {
        const scale = Math.min(1, MAX_IMAGE_DIMENSION / Math.max(img.width, img.height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        const ctx = canvas.getContext('2d');
        if (!ctx) { reject(new Error('Canvas not supported')); return; }
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        resolve(canvas.toDataURL('image/jpeg', 0.85));
      };
      img.onerror = () => reject(new Error('Could not read image file'));
      img.src = reader.result as string;
    };
    reader.onerror = () => reject(new Error('Could not read file'));
    reader.readAsDataURL(file);
  });
}

// ── types ──────────────────────────────────────────────────────────────────────

type DropInfo =
  | { type: 'snap'; sectionIdx: number }
  | { type: 'insert'; beforeGroupIdx: number | 'end' };

interface Props {
  template: ReportTemplate | null;
  onChange: (t: ReportTemplate) => void;
  adapter: IPlatformAdapter;
  viewMode: 'builder' | 'json';
  onParseError: (err: string | null) => void;
  onSectionExpand?: (idx: number) => void;
}

// ── section style pickers ─────────────────────────────────────────────────────

const BORDER_SIDE_OPTIONS = [
  { value: '',           text: 'None' },
  { value: 'left',       text: 'Left' },
  { value: 'right',      text: 'Right' },
  { value: 'left-right', text: 'Left + Right' },
  { value: 'top',        text: 'Top' },
  { value: 'bottom',     text: 'Bottom' },
  { value: 'all',        text: 'All sides' },
];

interface SectionStylePickersProps {
  style?: SectionStyle;
  onChange: (patch: Partial<SectionStyle>) => void;
  bgPlaceholder?: string;
}

export interface TemplateBuilderHandle {
  focusSection: (index: number) => void;
}

const SectionStylePickers: React.FC<SectionStylePickersProps> = ({ style, onChange, bgPlaceholder }) => (
  <div style={{ marginTop: 8, paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.08)' }}>
    <div style={{ display: 'flex', gap: 8 }}>
      <EuiFormRow label="Section bg" display="rowCompressed" style={{ flex: 1 }}>
        <EuiColorPicker
          compressed
          format="hex"
          isClearable
          placeholder={bgPlaceholder ?? 'Transparent'}
          color={style?.bg ?? ''}
          onChange={(text) => onChange({ bg: text || undefined })}
        />
      </EuiFormRow>
      <EuiFormRow label="Border color" display="rowCompressed" style={{ flex: 1 }}>
        <EuiColorPicker
          compressed
          format="hex"
          isClearable
          color={style?.borderColor ?? ''}
          onChange={(text) => onChange({ borderColor: text || undefined })}
        />
      </EuiFormRow>
    </div>
    <EuiFormRow label="Border sides" display="rowCompressed">
      <EuiSelect
        compressed
        options={BORDER_SIDE_OPTIONS}
        value={style?.borderSides ?? ''}
        disabled={!style?.borderColor}
        onChange={(e) =>
          onChange({ borderSides: (e.target.value as BorderSides) || undefined })
        }
      />
    </EuiFormRow>
  </div>
);

// ── text typography pickers ───────────────────────────────────────────────────

const FONT_OPTIONS = [
  { value: '',                                        text: 'Default' },
  { value: 'system-ui, sans-serif',                   text: 'Sans-serif (system)' },
  { value: 'Georgia, serif',                          text: 'Georgia' },
  { value: '"Times New Roman", Times, serif',         text: 'Times New Roman' },
  { value: 'Inter, system-ui, sans-serif',            text: 'Inter' },
  { value: '"Courier New", Courier, monospace',       text: 'Courier New' },
];

const SIZE_OPTIONS = [
  { value: '',   text: 'Default' },
  { value: '11', text: 'XS (11px)' },
  { value: '13', text: 'Small (13px)' },
  { value: '15', text: 'Normal (15px)' },
  { value: '17', text: 'Large (17px)' },
  { value: '20', text: 'XL (20px)' },
  { value: '24', text: 'XXL (24px)' },
];

interface TextTypographyPickersProps {
  style?: SectionStyle;
  onChange: (patch: Partial<SectionStyle>) => void;
}

const TextTypographyPickers: React.FC<TextTypographyPickersProps> = ({ style, onChange }) => (
  <div style={{ marginTop: 8, paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.08)' }}>
    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
      <EuiFormRow label="Font" display="rowCompressed" style={{ flex: 2, minWidth: 120 }}>
        <EuiSelect
          compressed
          options={FONT_OPTIONS}
          value={style?.fontFamily ?? ''}
          onChange={(e) => onChange({ fontFamily: e.target.value || undefined })}
        />
      </EuiFormRow>
      <EuiFormRow label="Size" display="rowCompressed" style={{ flex: 1, minWidth: 90 }}>
        <EuiSelect
          compressed
          options={SIZE_OPTIONS}
          value={style?.fontSize ? String(style.fontSize) : ''}
          onChange={(e) =>
            onChange({ fontSize: e.target.value ? parseInt(e.target.value, 10) : undefined })
          }
        />
      </EuiFormRow>
      <EuiFormRow label="Style" display="rowCompressed">
        <EuiButtonGroup
          legend="Font style"
          buttonSize="compressed"
          type="multi"
          options={[
            { id: 'bold',   label: 'B' },
            { id: 'italic', label: 'I' },
          ]}
          idToSelectedMap={{
            bold:   style?.fontWeight === 'bold',
            italic: style?.fontStyle  === 'italic',
          }}
          onChange={(id: string) => {
            if (id === 'bold')
              onChange({ fontWeight: style?.fontWeight === 'bold' ? undefined : 'bold' });
            else
              onChange({ fontStyle: style?.fontStyle === 'italic' ? undefined : 'italic' });
          }}
        />
      </EuiFormRow>
    </div>
  </div>
);

// ── filter pickers ───────────────────────────────────────────────────
interface VizFiltersEditorProps {
  adapter: IPlatformAdapter;
  section: Extract<ReportSection, { type: 'visualization' }>;
  sectionIdx: number;
  updateSection: (idx: number, patch: Partial<ReportSection>) => void;
}

const VizFiltersEditor: React.FC<VizFiltersEditorProps> = ({ adapter, section, sectionIdx, updateSection }) => {
  const [availableFields, setAvailableFields] = useState<DataViewLike['fields']>([]);
  const [existingInfo, setExistingInfo] = useState<{
      filters: Array<{ field: string; value: string }>;
      query?: string;
      isVega?: boolean;
      hasVegaSignalFilter?: boolean;
    }>({ filters: [] });
  useEffect(() => {
    if (!section.savedObjectId) {
      setAvailableFields([]);
      return;
    }
    let cancelled = false;
    adapter.getVisualizationFields(section.savedObjectId)
      .then((fields) => { if (!cancelled) setAvailableFields(fields); })
      .catch(() => { if (!cancelled) setAvailableFields([]); }); // silent fallback to free text
    return () => { cancelled = true; };
  }, [section.savedObjectId]);

  useEffect(() => {
    if (!section.savedObjectId) {
      setExistingInfo({ filters: [] });
      return;
    }
    let cancelled = false;
    adapter.getExistingFiltersForVisualization(section.savedObjectId)
      .then((info) => { if (!cancelled) setExistingInfo(info); })
      .catch(() => { if (!cancelled) setExistingInfo({ filters: [] }); }); // silent fallback — just don't show the hint
    return () => { cancelled = true; };
  }, [section.savedObjectId]);

  return (
    <EuiAccordion
      id={`filters-viz-${sectionIdx}`}
      buttonContent={<strong style={{ fontSize: 12 }}>Visualization Filters</strong>}
    >
      <div style={{ paddingTop: 8 }}>

        {existingInfo.isVega && existingInfo.hasVegaSignalFilter && (
          <EuiCallOut size="s" title="This Vega visualization injects a filter via a signal expression" color="warning" style={{ marginBottom: 8 }}>
            <p>
              This visualization uses <code>opensearchDashboardsAddFilter</code> (or similar) in its Vega spec,
              which applies a filter directly at render time rather than storing it as a normal saved filter.
              It can't be discovered or overridden here — check the visualization's own spec if you need to
              adjust this behavior.
            </p>
          </EuiCallOut>
        )}

        {(existingInfo.filters.length > 0 || existingInfo.query) && (
          <EuiCallOut size="s" title="This visualization already has its own base query/filter(s):" color="primary" style={{ marginBottom: 8 }}>
            {existingInfo.query && (
              <p style={{ fontFamily: 'monospace', fontSize: 11, whiteSpace: 'pre-wrap', marginBottom: 6 }}>
                {existingInfo.query}
              </p>
            )}
            {existingInfo.filters.length > 0 && (
              <>
                <ul style={{ marginBottom: 6 }}>
                  {existingInfo.filters.map((f, i) => <li key={i}>{f.field} = {f.value}</li>)}
                </ul>
                <EuiButtonEmpty
                  size="xs"
                  onClick={() => {
                    const next: SectionFilter[] = [
                      ...(section.filters ?? []),
                      ...existingInfo.filters.map((f) => ({ field: f.field, type: 'term' as const, value: f.value })),
                    ];
                    updateSection(sectionIdx, { filters: next });
                  }}
                >
                  Add these filters as local overrides
                </EuiButtonEmpty>
              </>
            )}
          </EuiCallOut>
        )}

        <EuiFormRow label="Time range override" display="rowCompressed" helpText="Leave unset to use the report's global time range.">
          {section.timeRange ? (
            <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
              <EuiFlexItem>
                <EuiSuperDatePicker
                  start={section.timeRange.from}
                  end={section.timeRange.to}
                  onTimeChange={({ start, end }: { start: string; end: string }) =>
                    updateSection(sectionIdx, { timeRange: { from: start, to: end } })
                  }
                  showUpdateButton={false}
                  isAutoRefreshOnly={false}
                  compressed
                />
              </EuiFlexItem>
              <EuiFlexItem grow={false}>
                <EuiButtonIcon
                  iconType="cross"
                  color="danger"
                  aria-label="Clear time range override"
                  onClick={() => updateSection(sectionIdx, { timeRange: undefined })}
                />
              </EuiFlexItem>
            </EuiFlexGroup>
          ) : (
            <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
              <EuiFlexItem>
                <EuiText size="xs" color="subdued">
                  <p>Using the report's global time range.</p>
                </EuiText>
              </EuiFlexItem>
              <EuiFlexItem grow={false}>
                <EuiButtonEmpty
                  size="xs"
                  onClick={() => updateSection(sectionIdx, { timeRange: { from: 'now-24h', to: 'now' } })}
                >
                  Set override
                </EuiButtonEmpty>
              </EuiFlexItem>
            </EuiFlexGroup>
          )}
        </EuiFormRow>
        <EuiSpacer size="s" />

        {(!section.filters || section.filters.length === 0) && (
          <EuiText size="xs" color="subdued">
            <p>No local filters. This visualization uses the global report filters. Adding a filter here on a field overrides the global filter for that same field.</p>
          </EuiText>
        )}

        {section.filters?.map((f: SectionFilter, fIdx: number) => {
          const updateFilter = (patch: Partial<SectionFilter>) => {
            const next = [...(section.filters ?? [])];
            next[fIdx] = { ...f, ...patch } as SectionFilter;
            updateSection(sectionIdx, { filters: next });
          };
          const removeFilter = () => {
            const next = (section.filters ?? []).filter((_, i) => i !== fIdx);
            updateSection(sectionIdx, { filters: next });
          };
          return (
            <EuiPanel key={fIdx} paddingSize="s" style={{ marginBottom: 6 }}>
              <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
                <EuiFlexItem grow={2}>
                  <EuiComboBox
                    compressed
                    singleSelection={{ asPlainText: true }}
                    placeholder={availableFields.length > 0 ? 'Select field...' : 'field.path'}
                    options={availableFields.map((fld) => ({ label: fld.name }))}
                    selectedOptions={f.field ? [{ label: f.field }] : []}
                    onChange={(sel) => updateFilter({ field: sel[0]?.label ?? '' })}
                    onCreateOption={(value) => updateFilter({ field: value })}
                  />
                </EuiFlexItem>

                {f.type === 'term' && (
                  <EuiFlexItem grow={3}>
                    <EuiFieldText compressed placeholder="value" value={f.value} onChange={(e) => updateFilter({ value: e.target.value })} />
                  </EuiFlexItem>
                )}
                {f.type === 'range' && (
                  <>
                    <EuiFlexItem grow={2}>
                      <EuiFieldText compressed placeholder="min" value={f.min ?? ''} onChange={(e) => updateFilter({ min: e.target.value })} />
                    </EuiFlexItem>
                    <EuiFlexItem grow={1}>
                      <EuiFieldText compressed placeholder="max" value={f.max ?? ''} onChange={(e) => updateFilter({ max: e.target.value })} />
                    </EuiFlexItem>
                  </>
                )}
                {f.type === 'date_range' && (
                  <>
                    <EuiFlexItem grow={2}>
                      <EuiFieldText compressed placeholder="from (now-7d, now/d, ISO date)" value={f.from ?? ''} onChange={(e) => updateFilter({ from: e.target.value })} />
                    </EuiFlexItem>
                    <EuiFlexItem grow={1}>
                      <EuiFieldText compressed placeholder="to (now, ISO date)" value={f.to ?? ''} onChange={(e) => updateFilter({ to: e.target.value })} />
                    </EuiFlexItem>
                  </>
                )}

                <EuiFlexItem grow={false} style={{ width: 130 }}>
                  <EuiSelect
                    compressed
                    options={[
                      { value: 'term', text: 'term' },
                      { value: 'range', text: 'range' },
                      { value: 'date_range', text: 'date_range' },
                    ]}
                    value={f.type}
                    onChange={(e) => {
                      const type = e.target.value as SectionFilter['type'];
                      if (type === 'term') updateFilter({ field: f.field, type, value: '' });
                      else if (type === 'range') updateFilter({ field: f.field, type, min: '', max: '' });
                      else updateFilter({ field: f.field, type, from: '', to: '' });
                    }}
                  />
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButtonIcon iconType="cross" color="danger" aria-label="Remove filter" onClick={removeFilter} />
                </EuiFlexItem>
              </EuiFlexGroup>
            </EuiPanel>
          );
        })}

        <EuiButton
          size="s"
          iconType="plus"
          fullWidth
          onClick={() => {
            const next: SectionFilter[] = [...(section.filters ?? []), { field: '', type: 'term', value: '' }];
            updateSection(sectionIdx, { filters: next });
          }}
        >
          Add Filter
        </EuiButton>
      </div>
    </EuiAccordion>
  );
};

// ── insert zone ────────────────────────────────────────────────────────────────

interface InsertZoneProps {
  active: boolean;
  onDragOver: (e: React.DragEvent) => void;
  onDragLeave: () => void;
  onDrop: (e: React.DragEvent) => void;
}

const InsertZone: React.FC<InsertZoneProps> = ({ active, onDragOver, onDragLeave, onDrop }) => (
  <div
    onDragOver={onDragOver}
    onDragLeave={onDragLeave}
    onDrop={onDrop}
    style={{
      height: active ? 22 : 6,
      transition: 'height 0.12s ease',
      display: 'flex',
      alignItems: 'center',
    }}
  >
    {active && (
      <div style={{ width: '100%', height: 3, background: '#00bcd4', borderRadius: 2 }} />
    )}
  </div>
);

// ── component ──────────────────────────────────────────────────────────────────

export const TemplateBuilder = React.forwardRef<TemplateBuilderHandle, Props>(({
  template,
  onChange,
  adapter,
  viewMode,
  onParseError,
  onSectionExpand,
}, ref) => {
  const [draftJson, setDraftJson] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const [expandedSet, setExpandedSet] = useState<Set<number>>(new Set());
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [dropInfo, setDropInfo] = useState<DropInfo | null>(null);
  // Per-section image upload errors, keyed by section index, so a failure is
  // reported next to the control that caused it. Replaces an alert(), which
  // blocks the page, cannot be dismissed in place, and is easy to miss when
  // the file picker closes at the same moment.
  const [imageErrors, setImageErrors] = useState<Record<number, string>>({});
  const prevViewModeRef = useRef(viewMode);
  const builderScrollRef = useRef<HTMLDivElement>(null);
  const sectionRefs = useRef<Record<number, HTMLDivElement | null>>({});

  // Finds the index of the first section whose bottom edge is still below the
  // sticky toolbar — i.e. the section currently in view (or about to scroll
  // into view). New sections get inserted right before it, so "Add" acts on
  // wherever you're currently looking rather than always appending at the end.
  function getInsertionIndex(): number {
    const container = builderScrollRef.current;
    if (!container || !template) return template?.sections.length ?? 0;
    const containerTop = container.getBoundingClientRect().top;
    const STICKY_TOOLBAR_HEIGHT = 95; // clears the sticky Sections toolbar
    for (let i = 0; i < template.sections.length; i++) {
      const el = sectionRefs.current[i];
      if (!el) continue;
      const rect = el.getBoundingClientRect();
      if (rect.bottom > containerTop + STICKY_TOOLBAR_HEIGHT) {
        return i;
      }
    }
    return template.sections.length; // nothing in view below the fold — append at end
  }
  
  useEffect(() => {
    setDraftJson(template ? JSON.stringify(template, null, 2) : '');
    setParseError(null);
    onParseError(null);
    setExpandedSet(new Set());
  }, [template?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const prev = prevViewModeRef.current;
    prevViewModeRef.current = viewMode;
    if (viewMode === 'json' && prev === 'builder') {
      if (template) setDraftJson(JSON.stringify(template, null, 2));
      setParseError(null);
      onParseError(null);
    } else if (viewMode === 'builder' && prev === 'json') {
      setParseError(null);
      onParseError(null);
    }
  }, [viewMode]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    onParseError(parseError);
  }, [parseError]); // eslint-disable-line react-hooks/exhaustive-deps

  useImperativeHandle(ref, () => ({
    focusSection(idx: number) {
      setExpandedSet((prev) => {
        const next = new Set(prev);
        next.add(idx);
        return next;
      });
      requestAnimationFrame(() => {
        const container = builderScrollRef.current;
        const target = sectionRefs.current[idx];
        console.log('focusSection', { idx, container: !!container, target: !!target });
        if (!container || !target) return;
        const containerRect = container.getBoundingClientRect();
        const targetRect = target.getBoundingClientRect();
        const offset = targetRect.top - containerRect.top + container.scrollTop - 24; // small top padding
        console.log('computed offset', offset);
        console.log('scroll dims', {
          scrollHeight: container.scrollHeight,
          clientHeight: container.clientHeight,
          canScroll: container.scrollHeight > container.clientHeight,
        });
        container.scrollTo({ top: offset, behavior: 'smooth' });
      });
    },
  }));
  // ── json mode ────────────────────────────────────────────────────────────────

  const handleJsonChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const json = e.target.value;
    setDraftJson(json);
    try {
      onChange(validateTemplate(JSON.parse(json)));
      setParseError(null);
    } catch (err: any) {
      setParseError(err.message || String(err));
    }
  };

  // ── builder helpers ──────────────────────────────────────────────────────────

  const update = (patch: Partial<ReportTemplate>) => {
    if (!template) return;
    onChange({ ...template, ...patch });
  };

  const updateSection = (idx: number, patch: Partial<ReportSection>) => {
    if (!template) return;
    onChange({
      ...template,
      sections: template.sections.map((s, i) =>
        i === idx ? ({ ...s, ...patch } as ReportSection) : s
      ),
    });
  };

  const updateSectionStyle = (idx: number, patch: Partial<SectionStyle>) => {
    if (!template) return;
    const s = template.sections[idx];
    const newStyle = { ...s.style, ...patch };
    const hasAny = Object.values(newStyle).some((v) => v !== undefined);
    updateSection(idx, { style: hasAny ? newStyle : undefined } as Partial<ReportSection>);
  };

  const vizSections = template?.sections.filter((s) => s.type === 'visualization') ?? [];
  const allVizShowAllRows = vizSections.length > 0 && vizSections.every((s) => !!(s as any).showAllRows);

  const toggleAllShowAllRows = () => {
    if (!template) return;
    const next = !allVizShowAllRows;
    onChange({
      ...template,
      sections: template.sections.map((s) =>
        s.type === 'visualization' ? ({ ...s, showAllRows: next || undefined } as any) : s
      ),
    });
  };

  const addImageSection = () => {
    if (!template) return;
    const idx = getInsertionIndex();
    const sections = [...template.sections];
    sections.splice(idx, 0, { type: 'image' as const, src: '' });
    onChange({ ...template, sections: rebalanceOrphans(sections) });
    setExpandedSet(new Set([idx]));
  };

  const addTextSection = () => {
    if (!template) return;
    const idx = getInsertionIndex();
    const sections = [...template.sections];
    sections.splice(idx, 0, { type: 'text' as const, content: '' });
    onChange({ ...template, sections: rebalanceOrphans(sections) });
    setExpandedSet(new Set([idx]));
  };

  const addVizSection = () => {
    if (!template) return;
    const idx = getInsertionIndex();
    const sections = [...template.sections];
    sections.splice(idx, 0, { type: 'visualization' as const, title: '', savedObjectId: '', height: 300 });
    onChange({ ...template, sections: rebalanceOrphans(sections) });
    setExpandedSet(new Set([idx]));
  };

  const addPageBreakSection = () => {
    if (!template) return;
    const idx = getInsertionIndex();
    const sections = [...template.sections];
    sections.splice(idx, 0, { type: 'pagebreak' as const });
    onChange({ ...template, sections: rebalanceOrphans(sections) });
  };

  const deleteSection = (idx: number) => {
    if (!template) return;
    // Rebalance the row after removal
    const sections = [...template.sections];
    const groups = computeRowGroups(sections);
    const grp = groups.find((g) => g.includes(idx))!;
    sections.splice(idx, 1);
    const shift = (i: number) => (i > idx ? i - 1 : i);
    const remaining = grp.filter((i) => i !== idx).map(shift);
    const w = widthForCount(remaining.length);
    remaining.forEach((i) => { sections[i] = { ...sections[i], width: w }; });
    onChange({ ...template, sections });
    setExpandedSet((prev) => {
      const next = new Set<number>();
      prev.forEach((i) => { if (i !== idx) next.add(i > idx ? i - 1 : i); });
      return next;
    });
  };

  const duplicateSection = (idx: number) => {
    if (!template) return;
    const original = template.sections[idx];
    // Deep clone via JSON round-trip — safe here since ReportSection is plain
    // data (no functions/dates), same assumption the JSON view already relies on.
    const clone: ReportSection = JSON.parse(JSON.stringify(original));
    const sections = [...template.sections];
    sections.splice(idx + 1, 0, clone);

    // Duplicating into an existing row would silently exceed the 3-per-row cap,
    // so the clone always starts a fresh full-width row rather than trying to
    // squeeze into whatever group the original was in.
    clone.width = undefined;

    onChange({ ...template, sections });
    setExpandedSet(new Set([idx + 1]));
  };

  const moveSection = (idx: number, dir: -1 | 1) => {
    if (!template) return;
    const target = idx + dir;
    if (target < 0 || target >= template.sections.length) return;
    const sections = [...template.sections];
    [sections[idx], sections[target]] = [sections[target], sections[idx]];
    onChange({ ...template, sections });
    setExpandedSet((prev) => {
      const hasIdx = prev.has(idx);
      const hasTarget = prev.has(target);
      if (hasIdx === hasTarget) return prev;
      const next = new Set(prev);
      if (hasIdx) { next.delete(idx); next.add(target); }
      else { next.delete(target); next.add(idx); }
      return next;
    });
  };

  // ── drag-drop: snap section onto another section's row ───────────────────────

  const handleSnapDrop = (targetSectionIdx: number) => {
    if (dragIdx === null || !template) { setDragIdx(null); setDropInfo(null); return; }
    if (dragIdx === targetSectionIdx) { setDragIdx(null); setDropInfo(null); return; }

    // don't allow pagebreak row to merge with others
    const draggedSection = template.sections[dragIdx];
    const targetSection = template.sections[targetSectionIdx];
    if (draggedSection.type === 'pagebreak' || targetSection.type === 'pagebreak') {
      setDragIdx(null); setDropInfo(null); return;
    }

    const sections = [...template.sections];
    const groups = computeRowGroups(sections);
    const dragGroup = groups.find((g) => g.includes(dragIdx))!;
    const targetGroup = groups.find((g) => g.includes(targetSectionIdx))!;

    if (dragGroup === targetGroup) { setDragIdx(null); setDropInfo(null); return; }
    if (targetGroup.length >= 3) { setDragIdx(null); setDropInfo(null); return; }

    const [moved] = sections.splice(dragIdx, 1);
    const shift = (i: number) => (i > dragIdx ? i - 1 : i);

    // Rebalance old row
    const oldGroup = dragGroup.filter((i) => i !== dragIdx).map(shift);
    const oldW = widthForCount(oldGroup.length);
    oldGroup.forEach((i) => { sections[i] = { ...sections[i], width: oldW }; });

    // Insert right after the target section
    const shiftedTargetIdx = shift(targetSectionIdx);
    sections.splice(shiftedTargetIdx + 1, 0, moved);

    // Rebalance new row: original target group + dragged
    const shiftedTargetGroup = targetGroup.map(shift);
    const finalGroup = shiftedTargetGroup.map((i) => (i >= shiftedTargetIdx + 1 ? i + 1 : i));
    finalGroup.push(shiftedTargetIdx + 1);
    const newW = widthForCount(finalGroup.length);
    finalGroup.forEach((i) => { sections[i] = { ...sections[i], width: newW }; });

    onChange({ ...template, sections });
    setExpandedSet(new Set([shiftedTargetIdx + 1]));
    setDragIdx(null); setDropInfo(null);
  };

  // ── drag-drop: insert section between rows (extract to full-width) ────────────

  const handleInsertDrop = (beforeGroupIdx: number | 'end') => {
    if (dragIdx === null || !template) { setDragIdx(null); setDropInfo(null); return; }

    const sections = [...template.sections];
    const groups = computeRowGroups(sections);
    const dragGroup = groups.find((g) => g.includes(dragIdx))!;

    const [moved] = sections.splice(dragIdx, 1);
    const shift = (i: number) => (i > dragIdx ? i - 1 : i);

    // Rebalance old row
    const oldGroup = dragGroup.filter((i) => i !== dragIdx).map(shift);
    const oldW = widthForCount(oldGroup.length);
    oldGroup.forEach((i) => { sections[i] = { ...sections[i], width: oldW }; });

    // Determine insert position
    let insertAt: number;
    if (beforeGroupIdx === 'end') {
      insertAt = sections.length;
    } else {
      insertAt = shift(groups[beforeGroupIdx][0]);
    }

    sections.splice(insertAt, 0, { ...moved, width: undefined });
    onChange({ ...template, sections });
    setExpandedSet(new Set([insertAt]));
    setDragIdx(null); setDropInfo(null);
  };

  // ── filter / style helpers ────────────────────────────────────────────────────

  const addFilterField = () => {
    if (!template) return;
    update({ filterFields: [...template.filterFields, { field: '', type: 'term', value: '' }] });
  };

  const updateFilterField = (idx: number, patch: Partial<FilterField>) => {
    if (!template) return;
    update({
      filterFields: template.filterFields.map((f, i) => (i === idx ? ({ ...f, ...patch } as FilterField) : f)),
    });
  };

  const deleteFilterField = (idx: number) => {
    if (!template) return;
    update({ filterFields: template.filterFields.filter((_, i) => i !== idx) });
  };

  const updateStyle = (patch: Partial<ReportStyle>) => {
    if (!template) return;
    update({ style: { ...template.style, ...patch } });
  };

  // ── helpers ───────────────────────────────────────────────────────────────────

  const sectionPreview = (s: ReportSection) =>      // ← replace this whole assignment
    s.type === 'text'
      ? s.content.slice(0, 60).replace(/\n/g, ' ') || '(empty)'
      : s.type === 'pagebreak'
      ? 'Page break'
      : s.type === 'image'
      ? s.alt || (s.src ? 'Image' : '(no image selected)')
      : s.title || s.savedObjectTitle || s.savedObjectId || '(no visualization selected)';


  const isDraggingAny = dragIdx !== null;

  // ── render ────────────────────────────────────────────────────────────────────

  if (viewMode === 'json') {
    return (
      <div style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
        <textarea
          value={draftJson}
          onChange={handleJsonChange}
          onKeyDown={(e) => {
            if (e.key === 'Tab') {
              e.preventDefault();
              const ta = e.currentTarget;
              const start = ta.selectionStart ?? 0;
              const end = ta.selectionEnd ?? 0;
              const newVal = ta.value.slice(0, start) + '  ' + ta.value.slice(end);
              setDraftJson(newVal);
              try {
                onChange(validateTemplate(JSON.parse(newVal)));
                setParseError(null);
              } catch (err: any) {
                setParseError(err.message || String(err));
              }
              requestAnimationFrame(() => {
                ta.selectionStart = ta.selectionEnd = start + 2;
              });
            }
          }}
          style={{
            flex: 1,
            minHeight: 200,
            fontFamily: 'monospace',
            fontSize: 13,
            lineHeight: 1.6,
            padding: 8,
            border: parseError ? '1px solid #BD271E' : '1px solid #D3DAE6',
            borderRadius: 4,
            resize: 'none',
            background: '#1a1b1f',
            color: '#DDD',
            boxSizing: 'border-box',
          }}
          spellCheck={false}
        />
        {parseError && (
          <EuiText size="xs" color="danger" style={{ marginTop: 4, flexShrink: 0 }}>
            <p>{parseError}</p>
          </EuiText>
        )}
      </div>
    );
  }

  if (!template) {
    return (
      <EuiText color="subdued" size="s">
        <p>Select a template to edit, or upload a new one.</p>
      </EuiText>
    );
  }

  const rowGroups = computeRowGroups(template.sections);

  return (
    <div ref={builderScrollRef} style={{ height: '100%', overflowY: 'auto' }}>
      <EuiFormRow label="Title" display="rowCompressed">
        <EuiFieldText
          compressed
          value={template.title}
          onChange={(e) => update({ title: e.target.value })}
        />
      </EuiFormRow>
      <EuiFormRow label="Description" display="rowCompressed" style={{ maxWidth: 'none' }}>
        <EuiTextArea
          compressed
          resize="both"
          rows={2}
          style={{ maxWidth: 800 }}
          value={template.description ?? ''}
          onChange={(e) => update({ description: e.target.value || undefined })}
          placeholder="Optional"
        />
      </EuiFormRow>

      <EuiSpacer size="m" />

      {/* ── sections ── */}
      <EuiFlexGroup
        alignItems="center"
        gutterSize="s"
        style={{
          marginBottom: 6,
          position: 'sticky',
          top: 0,
          zIndex: 10,
          background: 'var(--euiColorEmptyShade, #1a1b1f)',
          padding: '8px 4px',
        }}
      >
        <EuiFlexItem>
          <strong style={{ fontSize: 13 }}>Sections</strong>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="image" onClick={addImageSection}>
            Image
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="plus" onClick={addTextSection}>
            Text
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="visArea" onClick={addVizSection}>
            Visualization
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="editorHorizontalRule" onClick={addPageBreakSection}>
            Page Break
          </EuiButton>
        </EuiFlexItem>
      {/* {vizSections.length > 0 && (
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              iconType={allVizShowAllRows ? 'minusInCircle' : 'expand'}
              onClick={toggleAllShowAllRows}
              title="Toggle show-all-rows on all visualization sections (tables only; histograms revert automatically)"
            >
              {allVizShowAllRows ? 'Paginate all' : 'Expand all rows'}
            </EuiButton>
          </EuiFlexItem>
        )} */}
      </EuiFlexGroup>

      {template.sections.length === 0 && (
        <EuiText color="subdued" size="s" style={{ marginBottom: 8 }}>
          <p>No sections yet.</p>
        </EuiText>
      )}

      {/* ── section list: grouped by visual rows ── */}
      <div>
        {rowGroups.map((group, groupIdx) => {
          const isInsertActive =
            dropInfo?.type === 'insert' && dropInfo.beforeGroupIdx === groupIdx;

          return (
            <React.Fragment key={groupIdx}>
              {/* Insert zone above this row */}
              <InsertZone
                active={isDraggingAny && isInsertActive}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDropInfo({ type: 'insert', beforeGroupIdx: groupIdx });
                }}
                onDragLeave={() => {
                  if (dropInfo?.type === 'insert' && dropInfo.beforeGroupIdx === groupIdx)
                    setDropInfo(null);
                }}
                onDrop={(e) => { e.preventDefault(); handleInsertDrop(groupIdx); }}
              />

              {/* Row: sections side-by-side */}
              <div style={{ display: 'flex', gap: 4, marginBottom: 4 }}>
                {group.map((sectionIdx) => {
                  const section = template.sections[sectionIdx];
                  const isExpanded = expandedSet.has(sectionIdx);
                  const isDragging = dragIdx === sectionIdx;
                  const handleToggle = () => {
                    const allExpanded = group.every((i) => expandedSet.has(i));
                    setExpandedSet((prev) => {
                      const next = new Set(prev);
                      if (allExpanded) group.forEach((i) => next.delete(i));
                      else group.forEach((i) => next.add(i));
                      return next;
                    });
                    if (!allExpanded) {
                      onSectionExpand?.(sectionIdx);
                    }
                  };
                  const isSnapTarget =
                    dropInfo?.type === 'snap' && dropInfo.sectionIdx === sectionIdx;
                  const rowFull = group.length >= 3;

                  return (
                    <div
                      key={sectionIdx}
                      ref={(el) => { sectionRefs.current[sectionIdx] = el; }}
                      onDragOver={(e) => {
                        e.preventDefault();
                        if (dragIdx === null || dragIdx === sectionIdx) return;
                        const draggedSection = template.sections[dragIdx];
                        if (draggedSection.type === 'pagebreak' || section.type === 'pagebreak') return; // no snapping page breaks into rows
                        const groups = computeRowGroups(template.sections);
                        const dragGrp = groups.find((g) => g.includes(dragIdx));
                        const targetGrp = groups.find((g) => g.includes(sectionIdx));
                        const sameRow = dragGrp === targetGrp;
                        if (!sameRow && rowFull) return;
                        if (!sameRow) {
                          setDropInfo({ type: 'snap', sectionIdx });
                        }
                      }}
                      onDragLeave={(e) => {
                        if (
                          e.relatedTarget instanceof Node &&
                          e.currentTarget.contains(e.relatedTarget as Node)
                        ) return;
                        if (
                          dropInfo?.type === 'snap' &&
                          dropInfo.sectionIdx === sectionIdx
                        ) setDropInfo(null);
                      }}
                      onDrop={(e) => {
                        e.preventDefault();
                        if (dropInfo?.type === 'snap' && dropInfo.sectionIdx === sectionIdx) {
                          handleSnapDrop(sectionIdx);
                        }
                      }}
                      onDragEnd={() => { setDragIdx(null); setDropInfo(null); }}
                      style={{
                        flex: 1,
                        minWidth: 0,
                        position: 'relative',
                        opacity: isDragging ? 0.35 : 1,
                      }}
                    >
                      {/* Snap highlight overlay */}
                      {isSnapTarget && (
                        <div style={{
                          position: 'absolute', inset: 0,
                          background: 'rgba(0,188,212,0.12)',
                          border: '2px dashed rgba(0,188,212,0.8)',
                          borderRadius: 4, zIndex: 10, pointerEvents: 'none',
                        }} />
                      )}

                      <EuiPanel paddingSize="s">
                        <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
                          {/* Drag handle */}
                          <EuiFlexItem
                            grow={false}
                            draggable
                            onDragStart={(e) => {
                              e.dataTransfer.effectAllowed = 'move';
                              setDragIdx(sectionIdx);
                            }}
                            style={{
                              cursor: 'grab',
                              color: 'rgba(255,255,255,0.25)',
                              userSelect: 'none',
                              fontSize: 15,
                              lineHeight: 1,
                              padding: '0 2px',
                            }}
                          >
                            ⠿
                          </EuiFlexItem>
                          <EuiFlexItem
                            grow={false}
                            onClick={handleToggle}
                            style={{ cursor: 'pointer' }}
                          >
                            <EuiBadge color={section.type === 'text' ? 'hollow' : section.type === 'pagebreak' || section.type === 'image' ? 'default' : 'primary'}>
                              {section.type === 'text' ? 'TEXT' : section.type === 'pagebreak' ? 'BREAK' : section.type === 'image' ? 'IMG' : 'VIZ'}
                            </EuiBadge>
                          </EuiFlexItem>
                          {/* Only show preview text when not in a multi-column group (too narrow) */}
                          {group.length === 1 && (
                            <EuiFlexItem
                              style={{ minWidth: 0, cursor: 'pointer' }}
                              onClick={handleToggle}
                            >
                              <EuiText
                                size="s"
                                style={{
                                  whiteSpace: 'nowrap',
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  opacity: 0.8,
                                }}
                              >
                                {sectionPreview(section)}
                              </EuiText>
                            </EuiFlexItem>
                          )}
                          {group.length > 1 && (
                            <EuiFlexItem
                              grow={false}
                              style={{ cursor: 'pointer', minWidth: 0 }}
                              onClick={handleToggle}
                            >
                              <EuiText size="xs" style={{ opacity: 0.7, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: '8em' }}>
                                {sectionPreview(section)}
                              </EuiText>
                            </EuiFlexItem>
                          )}
                          <EuiFlexItem grow={false}>
                          <EuiButtonIcon
                            iconType="copy"
                            aria-label="Duplicate section"
                            size="s"
                            onClick={() => duplicateSection(sectionIdx)}
                          />
                        </EuiFlexItem>
                          <EuiFlexItem grow={false}>
                            <EuiButtonIcon
                              iconType="cross"
                              aria-label="Delete section"
                              size="s"
                              color="danger"
                              onClick={() => deleteSection(sectionIdx)}
                            />
                          </EuiFlexItem>
                        </EuiFlexGroup>

                        {isExpanded && (
                          <div style={{ marginTop: 8 }} onMouseDown={(e) => e.stopPropagation()}>
                            {section.type === 'text' ? (
                              <>
                                <EuiFormRow label="Content" display="rowCompressed">
                                  <EuiTextArea
                                    compressed
                                    resize="vertical"
                                    fullWidth
                                    style={{ fontFamily: 'monospace', fontSize: 12, minHeight: 80 }}
                                    value={section.content}
                                    onChange={(e) =>
                                      updateSection(sectionIdx, { content: e.target.value })
                                    }
                                  />
                                </EuiFormRow>
                                <EuiAccordion
                                  id={`style-text-${sectionIdx}`}
                                  buttonContent={<strong style={{ fontSize: 12 }}>Section Style</strong>}
                                >
                                  <div style={{ paddingTop: 8 }}>
                                    <TextTypographyPickers
                                      style={section.style}
                                      onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                    />
                                    <SectionStylePickers
                                      style={section.style}
                                      onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                    />
                                  </div>
                                </EuiAccordion>
                              </>
                            ) : section.type === 'image' ? (
                                <>
                                  <EuiFormRow label="Image" display="rowCompressed">
                                    <input
                                      type="file"
                                      accept="image/*"
                                      onChange={(e) => {
                                        const file = e.target.files?.[0];
                                        if (!file) return;
                                        setImageErrors((prev) => {
                                          const { [sectionIdx]: _cleared, ...rest } = prev;
                                          return rest;
                                        });
                                        downscaleImage(file)
                                          .then((dataUrl) => updateSection(sectionIdx, { src: dataUrl }))
                                          .catch((err) =>
                                            setImageErrors((prev) => ({
                                              ...prev,
                                              [sectionIdx]: err?.message || 'Could not read image file',
                                            }))
                                          );
                                      }}
                                    />
                                  </EuiFormRow>
                                  {imageErrors[sectionIdx] && (
                                    <EuiText size="xs" color="danger" style={{ marginBottom: 8 }}>
                                      <p>{imageErrors[sectionIdx]}</p>
                                    </EuiText>
                                  )}
                                  {section.src && (
                                    <img src={section.src} alt="" style={{ maxWidth: '100%', maxHeight: 160, display: 'block', marginBottom: 8, borderRadius: 4 }} />
                                  )}
                                  <EuiFormRow label="Alt text" display="rowCompressed" helpText="Optional description, shown if the image fails to load.">
                                    <EuiFieldText
                                      compressed
                                      fullWidth
                                      value={section.alt ?? ''}
                                      onChange={(e) => updateSection(sectionIdx, { alt: e.target.value || undefined })}
                                    />
                                  </EuiFormRow>
                                  <EuiAccordion
                                    id={`style-image-${sectionIdx}`}
                                    buttonContent={<strong style={{ fontSize: 12 }}>Section Style</strong>}
                                  >
                                    <div style={{ paddingTop: 8 }}>
                                      <SectionStylePickers
                                        style={section.style}
                                        onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                      />
                                    </div>
                                  </EuiAccordion>
                                </>
                            ) : section.type === 'pagebreak' ? (
                              <EuiText size="xs" color="subdued">
                                <p>Inserts a page break when exporting to PDF. No further settings.</p>
                              </EuiText>
                            ) : (
                              <>
                                <EuiFormRow label="Title" display="rowCompressed">
                                  <EuiFieldText
                                    compressed
                                    fullWidth
                                    value={section.title}
                                    onChange={(e) =>
                                      updateSection(sectionIdx, { title: e.target.value })
                                    }
                                  />
                                </EuiFormRow>
                                <EuiFormRow label="Visualization" display="rowCompressed">
                                  <VizPicker
                                    adapter={adapter}
                                    savedObjectId={section.savedObjectId}
                                    savedObjectTitle={section.savedObjectTitle}
                                    onChange={(id, title) =>
                                      updateSection(sectionIdx, { savedObjectId: id, savedObjectTitle: title })
                                    }
                                  />
                                </EuiFormRow>
                                <VizFiltersEditor
                                  adapter={adapter}
                                  section={section}
                                  sectionIdx={sectionIdx}
                                  updateSection={updateSection}
                                />
                                <EuiAccordion
                                  id={`style-viz-${sectionIdx}`}
                                  buttonContent={<strong style={{ fontSize: 12 }}>Section Style</strong>}
                                >
                                  <div style={{ paddingTop: 8 }}>
                                    <EuiFormRow label="Height (px)" display="rowCompressed">
                                      <EuiFieldNumber
                                        compressed
                                        value={section.height}
                                        onChange={(e) =>
                                          updateSection(sectionIdx, {
                                            height: parseInt(e.target.value, 10) || 300,
                                          })
                                        }
                                        min={100}
                                        max={1200}
                                        step={50}
                                      />
                                    </EuiFormRow>
                                    <EuiFormRow
                                      display="rowCompressed"
                                      helpText="Removes UI pagination so all fetched rows display. Does not increase the aggregation size — edit the saved object to raise a 'Top N' limit."
                                    >
                                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', fontSize: 12 }}>
                                        <input
                                          type="checkbox"
                                          checked={!!section.showAllRows}
                                          onChange={(e) =>
                                            updateSection(sectionIdx, { showAllRows: e.target.checked || undefined } as any)
                                          }
                                        />
                                        Show all rows (no pagination)
                                      </label>
                                    </EuiFormRow>
                                    <SectionStylePickers
                                      style={section.style}
                                      onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                      bgPlaceholder="#1a1b1f (default for visualizations)"
                                    />
                                  </div>
                                </EuiAccordion>
                              </>
                            )}
                          </div>
                        )}
                      </EuiPanel>
                    </div>
                  );
                })}
              </div>
            </React.Fragment>
          );
        })}

        {/* Insert zone at the end */}
        <InsertZone
          active={isDraggingAny && dropInfo?.type === 'insert' && dropInfo.beforeGroupIdx === 'end'}
          onDragOver={(e) => {
            e.preventDefault();
            setDropInfo({ type: 'insert', beforeGroupIdx: 'end' });
          }}
          onDragLeave={() => {
            if (dropInfo?.type === 'insert' && dropInfo.beforeGroupIdx === 'end')
              setDropInfo(null);
          }}
          onDrop={(e) => { e.preventDefault(); handleInsertDrop('end'); }}
        />
      </div>

      <EuiSpacer size="m" />

      {/* ── global filter fields ── */}
      <EuiAccordion
        id="report-filter-fields"
        buttonContent={<strong style={{ fontSize: 13 }}>Filter Fields</strong>}
        extraAction={
          <EuiButton size="s" iconType="plus" onClick={addFilterField}>
            Add filter
          </EuiButton>
        }
      >
        <div style={{ paddingTop: 8 }}>
          {template.filterFields.length === 0 && (
            <EuiText color="subdued" size="s">
              <p>No filter fields. Add one to let users scope the report at view time.</p>
            </EuiText>
          )}

          {template.filterFields.map((ff, idx) => (
            <EuiPanel key={idx} paddingSize="s" style={{ marginBottom: 6 }}>
              <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
                <EuiFlexItem grow={3}>
                  <EuiFieldText
                    compressed
                    placeholder="field.path.keyword"
                    value={ff.field}
                    onChange={(e) => updateFilterField(idx, { field: e.target.value })}
                  />
                </EuiFlexItem>

                {ff.type === 'term' && (
                  <EuiFlexItem grow={3}>
                    <EuiFieldText
                      compressed
                      placeholder="value"
                      value={ff.value}
                      onChange={(e) => updateFilterField(idx, { value: e.target.value })}
                    />
                  </EuiFlexItem>
                )}
                {ff.type === 'range' && (
                  <>
                    <EuiFlexItem grow={2}>
                      <EuiFieldText compressed placeholder="min" value={ff.min ?? ''} onChange={(e) => updateFilterField(idx, { min: e.target.value })} />
                    </EuiFlexItem>
                    <EuiFlexItem grow={1}>
                      <EuiFieldText compressed placeholder="max" value={ff.max ?? ''} onChange={(e) => updateFilterField(idx, { max: e.target.value })} />
                    </EuiFlexItem>
                  </>
                )}
                {ff.type === 'date_range' && (
                  <>
                    <EuiFlexItem grow={2}>
                      <EuiFieldText compressed placeholder="from (now-7d, ISO date)" value={ff.from ?? ''} onChange={(e) => updateFilterField(idx, { from: e.target.value })} />
                    </EuiFlexItem>
                    <EuiFlexItem grow={1}>
                      <EuiFieldText compressed placeholder="to (now, ISO date)" value={ff.to ?? ''} onChange={(e) => updateFilterField(idx, { to: e.target.value })} />
                    </EuiFlexItem>
                  </>
                )}

                <EuiFlexItem grow={false} style={{ width: 130 }}>
                  <EuiSelect
                    compressed
                    options={[
                      { value: 'term', text: 'term' },
                      { value: 'range', text: 'range' },
                      { value: 'date_range', text: 'date_range' },
                    ]}
                    value={ff.type}
                    onChange={(e) => {
                      const type = e.target.value as FilterField['type'];
                      if (type === 'term') updateFilterField(idx, { field: ff.field, type, value: '' });
                      else if (type === 'range') updateFilterField(idx, { field: ff.field, type, min: '', max: '' });
                      else updateFilterField(idx, { field: ff.field, type, from: '', to: '' });
                    }}
                  />
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButtonIcon
                    iconType="cross"
                    aria-label="Remove filter"
                    color="danger"
                    onClick={() => deleteFilterField(idx)}
                  />
                </EuiFlexItem>
              </EuiFlexGroup>
            </EuiPanel>
          ))}
        </div>
      </EuiAccordion>

      <EuiSpacer size="m" />

      {/* ── appearance ── */}
      <EuiAccordion id="report-appearance" buttonContent={<strong style={{ fontSize: 13 }}>Appearance</strong>}>
        <div style={{ paddingTop: 8 }}>
          {(
            [
              { key: 'headerBg',   label: 'Header background',  fallback: '#07192e' },
              { key: 'footerBg',   label: 'Footer background',  fallback: '#07192e' },
              { key: 'contentBg',  label: 'Content background', fallback: '#ffffff' },
              { key: 'textColor',  label: 'Document text',      fallback: '#1a1b1f' },
              { key: 'accentColor', label: 'Accent color',      fallback: '#00bcd4' },
            ] as Array<{ key: keyof ReportStyle; label: string; fallback: string }>
          ).map(({ key, label, fallback }) => (
            <EuiFormRow key={key} label={label} display="rowCompressed">
              <EuiColorPicker
                compressed
                format="hex"
                isClearable
                color={(template.style?.[key] as string | undefined) ?? fallback}
                onChange={(text) => updateStyle({ [key]: text || undefined })}
              />
            </EuiFormRow>
          ))}
          <EuiFormRow label="Content padding (px)" display="rowCompressed">
            <EuiFieldNumber
              compressed
              placeholder="20"
              value={template.style?.contentPadding ?? ''}
              onChange={(e) =>
                updateStyle({ contentPadding: parseInt(e.target.value, 10) || undefined })
              }
              min={0}
              max={60}
            />
          </EuiFormRow>
          <EuiFormRow label="Section spacing (px)" display="rowCompressed">
            <EuiFieldNumber
              compressed
              placeholder="32"
              value={template.style?.sectionSpacing ?? ''}
              onChange={(e) =>
                updateStyle({ sectionSpacing: parseInt(e.target.value, 10) || undefined })
              }
              min={0}
              max={80}
            />
          </EuiFormRow>
        </div>
      </EuiAccordion>

      <EuiSpacer size="l" />
    </div>
  );
});
TemplateBuilder.displayName = 'TemplateBuilder';