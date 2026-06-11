import React from 'react';
import { EuiMarkdownFormat } from '@elastic/eui';
import type { IPlatformAdapter } from '../interface';
import type { ReportSection } from '../types';

interface Props {
  adapter: IPlatformAdapter;
  section: ReportSection;
}

export const SectionRenderer: React.FC<Props> = ({ adapter: _adapter, section }) => {
  if (section.type === 'text') {
    return (
      <div className="smart-reports__section smart-reports__section--text">
        <EuiMarkdownFormat>{section.content}</EuiMarkdownFormat>
      </div>
    );
  }

  const embedUrl =
    `/app/visualize#/edit/${section.savedObjectId}` +
    `?embed=true&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-7d,to:now))` +
    `&_a=(filters:!())`;

  return (
    <div
      className="smart-reports__section smart-reports__section--viz"
      style={{ marginBottom: '1.5rem' }}
    >
      <strong style={{ display: 'block', marginBottom: 6 }}>{section.title}</strong>
      <iframe
        src={embedUrl}
        style={{
          width: '100%',
          height: section.height,
          border: 'none',
          borderRadius: 4,
        }}
        title={section.title}
      />
    </div>
  );
};
