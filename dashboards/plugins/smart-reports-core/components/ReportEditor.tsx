import React, { useEffect, useState, useRef } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiButtonGroup,
  EuiCallOut,
  EuiFieldText,
  EuiForm,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSelect,
  EuiSuperDatePicker,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate, SectionFilter, TimeRange } from '../types';
import { validateTemplate } from '../template/schema';
import { ExportButton } from './ExportButton';
import { TemplateBuilder, type TemplateBuilderHandle } from './TemplateBuilder';
import { ReportCanvas } from './ReportCanvas';

interface Props {
  adapter: IPlatformAdapter;
}

export const ReportEditor: React.FC<Props> = ({ adapter }) => {
  const [templates, setTemplates] = useState<ReportTemplate[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [liveTemplate, setLiveTemplate] = useState<ReportTemplate | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'builder' | 'json'>('builder');
  const [parseError, setParseError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [showNewModal, setShowNewModal] = useState(false);
  const [newTemplateName, setNewTemplateName] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [splitPct, setSplitPct] = useState(40);
  const [timeRange, setTimeRange] = useState<TimeRange>({ from: 'now-24h', to: 'now' });
  const fileInputRef = useRef<HTMLInputElement>(null);
  const previewRef = useRef<HTMLDivElement>(null);
  const splitContainerRef = useRef<HTMLDivElement>(null);
  const builderRef = useRef<TemplateBuilderHandle>(null);
  const [pendingFocusIndex, setPendingFocusIndex] = useState<number | null>(null);
  const previewScrollRef = useRef<HTMLDivElement>(null);

  const handleSectionClick = (idx: number) => {
    setPendingFocusIndex(idx);
    setViewMode('builder');
  };
  const handleSectionExpand = (idx: number) => {
    requestAnimationFrame(() => {
      const scrollContainer = previewScrollRef.current;
      const canvasRoot = previewRef.current;
      if (!scrollContainer || !canvasRoot) return;
      const target = canvasRoot.querySelector(`[data-sr-section-index="${idx}"]`) as HTMLElement | null;
      if (!target) return;
      const containerRect = scrollContainer.getBoundingClientRect();
      const targetRect = target.getBoundingClientRect();
      const offset = targetRect.top - containerRect.top + scrollContainer.scrollTop - 24;
      scrollContainer.scrollTo({ top: offset, behavior: 'smooth' });
    });
  };

  const handleDragStart = (e: React.MouseEvent) => {
    e.preventDefault();
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:col-resize;';
    document.body.appendChild(overlay);
    const onMove = (ev: MouseEvent) => {
      if (!splitContainerRef.current) return;
      const rect = splitContainerRef.current.getBoundingClientRect();
      setSplitPct(Math.min(75, Math.max(20, ((ev.clientX - rect.left) / rect.width) * 100)));
    };
    const onUp = () => {
      document.body.removeChild(overlay);
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  };

  useEffect(() => {
  if (viewMode === 'builder' && pendingFocusIndex !== null) {
      console.log('focus effect fired', pendingFocusIndex, 'ref exists?', !!builderRef.current);
      builderRef.current?.focusSection(pendingFocusIndex);
      setPendingFocusIndex(null);
    }
  }, [viewMode, pendingFocusIndex]);

  useEffect(() => {
    adapter
      .getTemplates()
      .then((ts) => {
        setTemplates(ts);
        if (ts.length > 0) setSelectedId(ts[0].id);
      })
      .catch((e) => setLoadError(String(e)));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const t = templates.find((t) => t.id === selectedId) || null;
    setLiveTemplate(t);
    setSaveError(null);
  }, [selectedId, templates]);

  const handleNew = async () => {
    const name = newTemplateName.trim();
    if (!name) return;
    setCreating(true);
    setSaveError(null);
    try {
      const saved = await adapter.saveTemplate({
        title: name,
        filterFields: [],
        comparisonEnabled: false,
        sections: [],
      });
      setTemplates((prev) => [...prev, saved]);
      setSelectedId(saved.id);
      setShowNewModal(false);
    } catch (err: any) {
      setSaveError(err.message || String(err));
    } finally {
      setCreating(false);
    }
  };

  const handleSave = async () => {
    if (!liveTemplate || !selectedId) return;
    setSaving(true);
    setSaveError(null);
    try {
      const { id: _id, ...attrs } = liveTemplate;
      const updated = await adapter.updateTemplate(selectedId, attrs);
      setTemplates((prev) => prev.map((t) => (t.id === selectedId ? updated : t)));
    } catch (err: any) {
      setSaveError(err.message || String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!selectedId || !window.confirm('Delete this template?')) return;
    try {
      await adapter.deleteTemplate(selectedId);
      const remaining = templates.filter((t) => t.id !== selectedId);
      setTemplates(remaining);
      setSelectedId(remaining.length > 0 ? remaining[0].id : '');
    } catch (err: any) {
      setSaveError(err.message || String(err));
    }
  };

  const handleExportJson = () => {
    if (!liveTemplate) return;
    const blob = new Blob([JSON.stringify(liveTemplate, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${liveTemplate.title.replace(/[^a-z0-9_-]/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    setUploadError(null);
    setUploading(true);
    try {
      const text = await file.text();
      const validated = validateTemplate(JSON.parse(text));
      const { id: _id, ...attrs } = validated;
      const saved = await adapter.saveTemplate(attrs);
      setTemplates((prev) => [...prev, saved]);
      setSelectedId(saved.id);
    } catch (err: any) {
      setUploadError(err.message || String(err));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const activeFilters: SectionFilter[] = liveTemplate?.filterFields ?? [];

  const selectOptions =
    templates.length === 0
      ? [{ value: '', text: '— no templates —' }]
      : templates.map((t) => ({ value: t.id, text: t.title }));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0, padding: '12px 16px', boxSizing: 'border-box' }}>

      {/* ── header row ── */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0, flexWrap: 'wrap' }}>
        <EuiTitle size="xs">
          <h2 style={{ margin: 0, whiteSpace: 'nowrap' }}>Reports</h2>
        </EuiTitle>
        <EuiSelect
          options={selectOptions}
          value={selectedId}
          onChange={(e) => setSelectedId(e.target.value)}
          disabled={templates.length === 0}
          style={{ maxWidth: 320 }}
        />
        <EuiButtonGroup
          legend="Edit mode"
          buttonSize="s"
          color="primary"
          options={[
            { id: 'builder', label: 'Builder', isDisabled: viewMode === 'json' && !!parseError },
            { id: 'json', label: 'JSON' },
          ]}
          idSelected={viewMode}
          onChange={(id) => setViewMode(id as 'builder' | 'json')}
        />
        <EuiToolTip content="Persist the current template definition to OpenSearch saved objects">
          <EuiButton
            size="s"
            fill
            disabled={!liveTemplate || !!parseError || saving}
            isLoading={saving}
            onClick={handleSave}
          >
            Save
          </EuiButton>
        </EuiToolTip>
        <div style={{ flex: 1 }} />
        <EuiSuperDatePicker
          start={timeRange.from}
          end={timeRange.to}
          onTimeChange={({ start, end }: { start: string; end: string }) =>
            setTimeRange({ from: start, to: end })
          }
          showUpdateButton={false}
          isAutoRefreshOnly={false}
          compressed
        />
        <EuiButton
          size="s"
          iconType="plusInCircle"
          onClick={() => { setNewTemplateName(''); setShowNewModal(true); }}
        >
          New Template
        </EuiButton>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json,application/json"
          style={{ display: 'none' }}
          onChange={handleFileChange}
        />
        <EuiButton
          size="s"
          iconType="importAction"
          isLoading={uploading}
          onClick={() => fileInputRef.current && fileInputRef.current.click()}
        >
          Import Template
        </EuiButton>
        {selectedId && (
          <EuiButton
            size="s"
            iconType="exportAction"
            disabled={!liveTemplate}
            onClick={handleExportJson}
          >
            Export Template
          </EuiButton>
        )}
        {selectedId && (
          <ExportButton
            templateTitle={liveTemplate ? liveTemplate.title : 'report'}
            getContainer={() => previewRef.current}
          />
        )}
        {selectedId && (
          <EuiButton size="s" color="danger" iconType="trash" onClick={handleDelete}>
            Delete
          </EuiButton>
        )}
      </div>

      {/* ── error banners ── */}
      {(loadError || uploadError || saveError) && (
        <EuiCallOut
          title={uploadError ? 'Upload failed' : saveError ? 'Save failed' : 'Error loading templates'}
          color="danger"
          iconType="alert"
          size="s"
          style={{ marginTop: 8, flexShrink: 0 }}
        >
          <p>{uploadError || saveError || loadError}</p>
        </EuiCallOut>
      )}

      <div style={{ height: 8, flexShrink: 0 }} />

      {/* ── split pane ── */}
      <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
        <div
          ref={splitContainerRef}
          style={{ display: 'flex', flex: 1, minHeight: 0 }}
        >
          {/* left: builder */}
          <div style={{ width: `${splitPct}%`, minWidth: 0, minHeight: 0, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <TemplateBuilder
              ref={builderRef}
              template={liveTemplate}
              onChange={setLiveTemplate}
              adapter={adapter}
              viewMode={viewMode}
              onParseError={setParseError}
              onSectionExpand={handleSectionExpand}
            />
          </div>

          {/* drag handle */}
          <div
            onMouseDown={handleDragStart}
            style={{ width: 6, flexShrink: 0, cursor: 'col-resize', background: '#3d3e42', margin: '0 4px', borderRadius: 3 }}
          />

          {/* right: preview */}
          <div ref={previewScrollRef} style={{ flex: 1, minWidth: 0, minHeight: 0, display: 'flex', flexDirection: 'column', overflow: 'auto' }}>
            <div style={{ padding: '4px 0 4px', flexShrink: 0, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: 12, opacity: 0.6 }}>Preview</strong>
            </div>
            {liveTemplate ? (
              <ReportCanvas ref={previewRef} adapter={adapter} template={liveTemplate} timeRange={timeRange} filters={activeFilters} onSectionClick={handleSectionClick}/>
            ) : (
              <EuiText color="subdued" size="s">
                <p>Select or upload a template to preview it.</p>
              </EuiText>
            )}
          </div>
        </div>

      </div>

      {showNewModal && (
        <EuiModal onClose={() => setShowNewModal(false)}>
          <EuiModalHeader>
            <EuiModalHeaderTitle>New Template</EuiModalHeaderTitle>
          </EuiModalHeader>
          <EuiModalBody>
            <EuiForm>
              <EuiFormRow label="Template name">
                <EuiFieldText
                  autoFocus
                  placeholder="My Report Template"
                  value={newTemplateName}
                  onChange={(e) => setNewTemplateName(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Enter' && newTemplateName.trim()) handleNew(); }}
                />
              </EuiFormRow>
            </EuiForm>
          </EuiModalBody>
          <EuiModalFooter>
            <EuiButtonEmpty onClick={() => setShowNewModal(false)}>Cancel</EuiButtonEmpty>
            <EuiButton
              fill
              isLoading={creating}
              disabled={!newTemplateName.trim() || creating}
              onClick={handleNew}
            >
              Create
            </EuiButton>
          </EuiModalFooter>
        </EuiModal>
      )}
    </div>
  );
};
