import React, { useEffect, useRef, useState } from 'react';
import {
  EuiButtonGroup,
  EuiButtonIcon,
  EuiBadge,
  EuiColorPicker,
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
} from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { BorderSides, FilterField, ReportSection, ReportTemplate, ReportStyle, SectionStyle, SectionWidth } from '../types';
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
}

const SectionStylePickers: React.FC<SectionStylePickersProps> = ({ style, onChange }) => (
  <div style={{ marginTop: 8, paddingTop: 8, borderTop: '1px solid rgba(255,255,255,0.08)' }}>
    <div style={{ display: 'flex', gap: 8 }}>
      <EuiFormRow label="Section bg" display="rowCompressed" style={{ flex: 1 }}>
        <EuiColorPicker
          compressed
          format="hex"
          isClearable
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

export const TemplateBuilder: React.FC<Props> = ({
  template,
  onChange,
  adapter,
  viewMode,
  onParseError,
}) => {
  const [draftJson, setDraftJson] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const [expandedSet, setExpandedSet] = useState<Set<number>>(new Set());
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [dropInfo, setDropInfo] = useState<DropInfo | null>(null);
  const prevViewModeRef = useRef(viewMode);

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

  const addTextSection = () => {
    if (!template) return;
    const sections = [...template.sections, { type: 'text' as const, content: '' }];
    onChange({ ...template, sections });
    setExpandedSet(new Set([sections.length - 1]));
  };

  const addVizSection = () => {
    if (!template) return;
    const sections = [
      ...template.sections,
      { type: 'visualization' as const, title: '', savedObjectId: '', height: 300 },
    ];
    onChange({ ...template, sections });
    setExpandedSet(new Set([sections.length - 1]));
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
    update({ filterFields: [...template.filterFields, { label: '', field: '', type: 'term' }] });
  };

  const updateFilterField = (idx: number, patch: Partial<FilterField>) => {
    if (!template) return;
    update({
      filterFields: template.filterFields.map((f, i) => (i === idx ? { ...f, ...patch } : f)),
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

  const sectionPreview = (s: ReportSection) =>
    s.type === 'text'
      ? s.content.slice(0, 60).replace(/\n/g, ' ') || '(empty)'
      : s.title || s.savedObjectId || '(no visualization selected)';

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
    <div style={{ height: '100%', overflowY: 'auto' }}>
      <EuiFormRow label="Title" display="rowCompressed">
        <EuiFieldText
          compressed
          value={template.title}
          onChange={(e) => update({ title: e.target.value })}
        />
      </EuiFormRow>
      <EuiFormRow label="Description" display="rowCompressed">
        <EuiFieldText
          compressed
          value={template.description ?? ''}
          onChange={(e) => update({ description: e.target.value || undefined })}
          placeholder="Optional"
        />
      </EuiFormRow>

      <EuiSpacer size="m" />

      {/* ── sections ── */}
      <EuiFlexGroup alignItems="center" gutterSize="s" style={{ marginBottom: 6 }}>
        <EuiFlexItem>
          <strong style={{ fontSize: 13 }}>Sections</strong>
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
        {vizSections.length > 0 && (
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
        )}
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
                  };
                  const isSnapTarget =
                    dropInfo?.type === 'snap' && dropInfo.sectionIdx === sectionIdx;
                  const rowFull = group.length >= 3;

                  return (
                    <div
                      key={sectionIdx}
                      draggable
                      onDragStart={(e) => {
                        e.dataTransfer.effectAllowed = 'move';
                        setDragIdx(sectionIdx);
                      }}
                      onDragOver={(e) => {
                        e.preventDefault();
                        if (dragIdx === null || dragIdx === sectionIdx) return;
                        // Only show snap target if the row isn't full (or dragged is already in this row)
                        const groups = computeRowGroups(template.sections);
                        const dragGrp = groups.find((g) => g.includes(dragIdx));
                        const targetGrp = groups.find((g) => g.includes(sectionIdx));
                        const sameRow = dragGrp === targetGrp;
                        if (!sameRow && rowFull) return; // row full, can't snap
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
                            <EuiBadge color={section.type === 'text' ? 'hollow' : 'primary'}>
                              {section.type === 'text' ? 'TEXT' : 'VIZ'}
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
                                <TextTypographyPickers
                                  style={section.style}
                                  onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                />
                                <SectionStylePickers
                                  style={section.style}
                                  onChange={(p) => updateSectionStyle(sectionIdx, p)}
                                />
                              </>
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
                                    onChange={(id) =>
                                      updateSection(sectionIdx, { savedObjectId: id })
                                    }
                                  />
                                </EuiFormRow>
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
                                />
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

      {/* ── filter fields ── */}
      <EuiFlexGroup alignItems="center" gutterSize="s" style={{ marginBottom: 6 }}>
        <EuiFlexItem>
          <strong style={{ fontSize: 13 }}>Filter Fields</strong>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="plus" onClick={addFilterField}>
            Add filter
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>

      {template.filterFields.length === 0 && (
        <EuiText color="subdued" size="s">
          <p>No filter fields. Add one to let users scope the report at view time.</p>
        </EuiText>
      )}

      {template.filterFields.map((ff, idx) => (
        <EuiFlexGroup key={idx} alignItems="center" gutterSize="s" style={{ marginBottom: 4 }}>
          <EuiFlexItem>
            <EuiFieldText
              compressed
              placeholder="Label"
              value={ff.label}
              onChange={(e) => updateFilterField(idx, { label: e.target.value })}
            />
          </EuiFlexItem>
          <EuiFlexItem grow={2}>
            <EuiFieldText
              compressed
              placeholder="field.path.keyword"
              value={ff.field}
              onChange={(e) => updateFilterField(idx, { field: e.target.value })}
            />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiSelect
              compressed
              options={[
                { value: 'term', text: 'term' },
                { value: 'range', text: 'range' },
                { value: 'date_range', text: 'date_range' },
              ]}
              value={ff.type}
              onChange={(e) =>
                updateFilterField(idx, { type: e.target.value as FilterField['type'] })
              }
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
      ))}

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
};
