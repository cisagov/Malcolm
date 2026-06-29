import type { ReportTemplate, DataViewLike, VizSearchResult, TimeRange, TermFilter } from './types';

export interface IPlatformAdapter {
  getTemplates(): Promise<ReportTemplate[]>;
  saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  deleteTemplate(id: string): Promise<void>;
  resolveDataView(id: string): Promise<DataViewLike>;
  renderVisualization(savedObjectId: string, container: HTMLElement, timeRange: TimeRange, filters?: TermFilter[], showAllRows?: boolean): Promise<void>;
  searchVisualizations(query: string): Promise<VizSearchResult[]>;
}
