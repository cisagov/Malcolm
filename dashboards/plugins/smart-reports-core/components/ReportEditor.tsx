import React, { useEffect, useState, useRef } from 'react';
import {
  EuiPage,
  EuiPageBody,
  EuiFlexGroup,
  EuiFlexItem,
  EuiPanel,
  EuiSelect,
  EuiButton,
  EuiCallOut,
  EuiSpacer,
  EuiText,
  EuiTitle,
  EuiBadge,
} from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate } from '../types';
import { validateTemplate } from '../template/schema';
import { SectionRenderer } from './SectionRenderer';
import { ExportButton } from './ExportButton';

interface Props {
  adapter: IPlatformAdapter;
}

export const ReportEditor: React.FC<Props> = ({ adapter }) => {
  const [templates, setTemplates] = useState<ReportTemplate[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [editedJson, setEditedJson] = useState('');
  const [liveTemplate, setLiveTemplate] = useState<ReportTemplate | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [splitPct, setSplitPct] = useState(40);
  const [splitHeight, setSplitHeight] = useState(600);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const previewRef = useRef<HTMLDivElement>(null);
  const splitContainerRef = useRef<HTMLDivElement>(null);
  const isDragging = useRef(false);

  const handleDragStart = (e: React.MouseEvent) => {
    e.preventDefault();
    isDragging.current = true;

    // Overlay captures all mouse events so dragging over the textarea/preview doesn't lose tracking
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:col-resize;';
    document.body.appendChild(overlay);

    const onMove = (ev: MouseEvent) => {
      if (!splitContainerRef.current) return;
      const rect = splitContainerRef.current.getBoundingClientRect();
      const pct = Math.min(75, Math.max(20, ((ev.clientX - rect.left) / rect.width) * 100));
      setSplitPct(pct);
    };
    const onUp = () => {
      isDragging.current = false;
      document.body.removeChild(overlay);
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  };

  const handleVerticalDragStart = (e: React.MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeight = splitHeight;
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:row-resize;';
    document.body.appendChild(overlay);
    const onMove = (ev: MouseEvent) => {
      setSplitHeight(Math.max(200, startHeight + (ev.clientY - startY)));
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
    if (t) {
      setEditedJson(JSON.stringify(t, null, 2));
      setLiveTemplate(t);
      setParseError(null);
      setSaveError(null);
    } else {
      setEditedJson('');
      setLiveTemplate(null);
    }
  }, [selectedId, templates]);

  const handleJsonChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const json = e.target.value;
    setEditedJson(json);
    setSaveError(null);
    try {
      setLiveTemplate(validateTemplate(JSON.parse(json)));
      setParseError(null);
    } catch (err: any) {
      setParseError(err.message || String(err));
    }
  };

  const handleSave = async () => {
    if (!liveTemplate || !selectedId || parseError) return;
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

  const selectOptions =
    templates.length === 0
      ? [{ value: '', text: '— no templates —' }]
      : templates.map((t) => ({ value: t.id, text: t.title }));

  const canSave = !parseError && !!liveTemplate && !!selectedId && !saving;

  return (
    <EuiPage paddingSize="l" style={{ height: '100%' }}>
      <EuiPageBody style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
        {/* Header */}
        <EuiFlexGroup alignItems="center" gutterSize="m" style={{ flexShrink: 0 }}>
          <EuiFlexItem grow={false}>
            <EuiTitle size="s">
              <h2 style={{ margin: 0 }}>Smart Reports</h2>
            </EuiTitle>
          </EuiFlexItem>
          <EuiFlexItem style={{ maxWidth: 360 }}>
            <EuiSelect
              options={selectOptions}
              value={selectedId}
              onChange={(e) => setSelectedId(e.target.value)}
              disabled={templates.length === 0}
            />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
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
              Upload template
            </EuiButton>
          </EuiFlexItem>
          {selectedId && (
            <EuiFlexItem grow={false}>
              <ExportButton
                templateTitle={liveTemplate ? liveTemplate.title : 'report'}
                getContainer={() => previewRef.current}
              />
            </EuiFlexItem>
          )}
          {selectedId && (
            <EuiFlexItem grow={false}>
              <EuiButton size="s" color="danger" iconType="trash" onClick={handleDelete}>
                Delete
              </EuiButton>
            </EuiFlexItem>
          )}
        </EuiFlexGroup>

        {(loadError || uploadError) && (
          <>
            <EuiSpacer size="s" />
            <EuiCallOut
              title={uploadError ? 'Upload failed' : 'Error loading templates'}
              color="danger"
              iconType="alert"
              size="s"
            >
              <p>{uploadError || loadError}</p>
            </EuiCallOut>
          </>
        )}

        <EuiSpacer size="m" />

        {!selectedId ? (
          <EuiText color="subdued">
            <p>Upload a template JSON to get started.</p>
          </EuiText>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column' }}>
          <div ref={splitContainerRef} style={{ display: 'flex', height: splitHeight, minHeight: 0 }}>
            {/* Left: JSON editor */}
            <div style={{ width: `${splitPct}%`, minWidth: 0, display: 'flex', flexDirection: 'column' }}>
              <EuiPanel
                paddingSize="m"
                style={{ display: 'flex', flexDirection: 'column', height: '100%', overflow: 'auto' }}
              >
                <EuiFlexGroup
                  alignItems="center"
                  gutterSize="s"
                  style={{ flexShrink: 0, marginBottom: 8 }}
                >
                  <EuiFlexItem>
                    <strong>Template JSON</strong>
                    {parseError && (
                      <EuiBadge color="danger" style={{ marginLeft: 8 }}>
                        parse error
                      </EuiBadge>
                    )}
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiButton
                      size="s"
                      fill
                      disabled={!canSave}
                      isLoading={saving}
                      onClick={handleSave}
                    >
                      Save
                    </EuiButton>
                  </EuiFlexItem>
                </EuiFlexGroup>

                <textarea
                  value={editedJson}
                  onChange={handleJsonChange}
                  style={{
                    width: '100%',
                    height: Math.max(150, splitHeight - 80),
                    minHeight: 150,
                    fontFamily: 'monospace',
                    fontSize: 13,
                    lineHeight: 1.6,
                    padding: 8,
                    border: parseError ? '1px solid #BD271E' : '1px solid #D3DAE6',
                    borderRadius: 4,
                    resize: 'vertical',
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
                {saveError && (
                  <EuiText size="xs" color="danger" style={{ marginTop: 4, flexShrink: 0 }}>
                    <p>Save failed: {saveError}</p>
                  </EuiText>
                )}
              </EuiPanel>
            </div>

            {/* Drag handle */}
            <div
              onMouseDown={handleDragStart}
              style={{
                width: 6,
                flexShrink: 0,
                cursor: 'col-resize',
                background: isDragging.current ? '#535966' : '#3d3e42',
                margin: '0 4px',
                borderRadius: 3,
              }}
            />

            {/* Right: live preview */}
            <div style={{ flex: 1, minWidth: 0, overflow: 'auto', resize: 'both' }}>
              <EuiPanel paddingSize="m" style={{ height: '100%', overflowY: 'auto' }}>
                <div ref={previewRef}>
                  <strong style={{ display: 'block', marginBottom: 12 }}>Preview</strong>
                  {liveTemplate ? (
                    <>
                      <EuiTitle size="m">
                        <h1>{liveTemplate.title}</h1>
                      </EuiTitle>
                      {liveTemplate.description && (
                        <EuiText color="subdued">
                          <p>{liveTemplate.description}</p>
                        </EuiText>
                      )}
                      <EuiSpacer size="m" />
                      {(liveTemplate.sections || []).map((section, i) => (
                        <SectionRenderer key={i} adapter={adapter} section={section} />
                      ))}
                    </>
                  ) : (
                    <EuiText color="subdued">
                      <p>Edit the JSON to see a preview.</p>
                    </EuiText>
                  )}
                </div>
              </EuiPanel>
            </div>
          </div>
          {/* Vertical drag handle */}
          <div
            onMouseDown={handleVerticalDragStart}
            style={{
              height: 6,
              cursor: 'row-resize',
              background: '#3d3e42',
              margin: '4px 0',
              borderRadius: 3,
              flexShrink: 0,
            }}
          />
          </div>
        )}
      </EuiPageBody>
    </EuiPage>
  );
};
