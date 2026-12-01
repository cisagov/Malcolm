import type { ReportTemplate, DataViewLike, VizSearchResult, TimeRange, SectionFilter } from './types';

export interface IPlatformAdapter {
  getTemplates(): Promise<ReportTemplate[]>;
  saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate>;
  deleteTemplate(id: string): Promise<void>;
  resolveDataView(id: string): Promise<DataViewLike>;
  renderVisualization(savedObjectId: string, container: HTMLElement, timeRange: TimeRange, filters?: SectionFilter[], showAllRows?: boolean): Promise<void>;
  searchVisualizations(query: string): Promise<VizSearchResult[]>;
  getVisualizationFields(savedObjectId: string): Promise<DataViewLike['fields']>;
  getExistingFiltersForVisualization(savedObjectId: string): Promise<{
    filters: Array<{ field: string; value: string }>;
    query?: string;
    isVega?: boolean;
    hasVegaSignalFilter?: boolean;
  }>;
}