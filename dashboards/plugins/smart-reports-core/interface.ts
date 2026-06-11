import type { ReportTemplate, DataViewLike } from './types';

export interface IPlatformAdapter {
  getTemplates(): Promise<ReportTemplate[]>;
  saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  deleteTemplate(id: string): Promise<void>;
  resolveDataView(id: string): Promise<DataViewLike>;
  renderVisualization(savedObjectId: string, container: HTMLElement): Promise<void>;
}
