import React, { useEffect, useState } from 'react';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate } from '../types';

interface Props {
  adapter: IPlatformAdapter;
  onSelect: (template: ReportTemplate) => void;
}

export const TemplateSelector: React.FC<Props> = ({ adapter, onSelect }) => {
  const [templates, setTemplates] = useState<ReportTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    adapter
      .getTemplates()
      .then(setTemplates)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [adapter]);

  if (loading) return <div>Loading templates…</div>;
  if (error) return <div>Error: {error}</div>;
  if (templates.length === 0) return <div>No templates found. Upload a template JSON to get started.</div>;

  return (
    <div className="custom-reports__template-selector">
      <h2>Select a Report Template</h2>
      <ul>
        {templates.map((t) => (
          <li key={t.id}>
            <button onClick={() => onSelect(t)}>
              <strong>{t.title}</strong>
              {t.description && <span> — {t.description}</span>}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
};
