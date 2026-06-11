export interface ReportTemplate {
  id: string;
  title: string;
  description?: string;
  filterFields: FilterField[];
  comparisonEnabled: boolean;
  sections: ReportSection[];
}

export interface FilterField {
  label: string;
  field: string;
  type: 'term' | 'range' | 'date_range';
}

export type ReportSection = TextSection | VisualizationSection;

export interface TextSection {
  type: 'text';
  content: string;
}

export interface VisualizationSection {
  type: 'visualization';
  title: string;
  savedObjectId: string;
  height: number;
}

export interface DataViewLike {
  id: string;
  title: string;
  fields: Array<{ name: string; type: string }>;
}

export interface ExportRequest {
  templateId: string;
  filters?: Record<string, unknown>;
  timeRange?: { from: string; to: string };
}
