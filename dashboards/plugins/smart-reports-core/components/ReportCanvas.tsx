import React, { useRef } from 'react';
import type { IPlatformAdapter } from '../interface';
import type { ReportTemplate } from '../types';
import { SectionRenderer } from './SectionRenderer';
import { ExportButton } from './ExportButton';

interface Props {
  adapter: IPlatformAdapter;
  template: ReportTemplate;
}

export const ReportCanvas: React.FC<Props> = ({ adapter, template }) => {
  const bodyRef = useRef<HTMLDivElement>(null);

  return (
    <div className="smart-reports__canvas report-canvas--ready">
      <div className="smart-reports__canvas-header">
        <h1>{template.title}</h1>
        <ExportButton
          templateTitle={template.title}
          getContainer={() => bodyRef.current}
        />
      </div>
      <div className="smart-reports__canvas-body" ref={bodyRef}>
        {!template.sections || template.sections.length === 0 ? (
          <p style={{ color: '#888' }}>This template has no sections.</p>
        ) : (
          template.sections.map((section, i) => (
            <SectionRenderer key={i} adapter={adapter} section={section} />
          ))
        )}
      </div>
    </div>
  );
};
