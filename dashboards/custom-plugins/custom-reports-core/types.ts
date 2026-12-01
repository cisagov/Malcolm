export interface ReportStyle {
  headerBg?: string;       // hex, default '#07192e'
  footerBg?: string;       // hex, default '#07192e'
  contentBg?: string;      // hex, default '#ffffff'
  textColor?: string;      // hex, default '#1a1b1f'
  accentColor?: string;    // hex, default '#00bcd4'
  contentPadding?: number; // px, default 20
  sectionSpacing?: number; // px gap between sections, default 32
}

export interface ReportTemplate {
  id: string;
  title: string;
  description?: string;
  filterFields: FilterField[];
  comparisonEnabled: boolean;
  sections: ReportSection[];
  style?: ReportStyle;
}

export type FilterField =
  | { field: string; type: 'term'; value: string }
  | { field: string; type: 'range'; min?: string; max?: string }
  | { field: string; type: 'date_range'; from?: string; to?: string };

export interface PageBreakSection {
  type: 'pagebreak';
  width?: SectionWidth;
  style?: SectionStyle;
}

export interface ImageSection {
  type: 'image';
  src: string;       // data URL (base64) — keeps the template fully self-contained/portable
  alt?: string;
  width?: SectionWidth;
  style?: SectionStyle; // reuse bg/border only; font fields are meaningless here but harmless if unset
}

export type ReportSection = TextSection | VisualizationSection | PageBreakSection | ImageSection;

export type SectionWidth = 'full' | 'half' | 'third';

export type BorderSides = 'left' | 'right' | 'left-right' | 'top' | 'bottom' | 'all';

export interface SectionStyle {
  bg?: string;
  borderColor?: string;
  borderSides?: BorderSides;
  fontFamily?: string;
  fontSize?: number;       // base px — ## headings scale relative to this
  fontWeight?: 'bold';
  fontStyle?: 'italic';
}

export interface TextSection {
  type: 'text';
  content: string;
  width?: SectionWidth;
  style?: SectionStyle;
}

export type SectionFilter =
  | { field: string; type: 'term'; value: string }
  | { field: string; type: 'range'; min?: string; max?: string }
  | { field: string; type: 'date_range'; from?: string; to?: string };

export interface VisualizationSection {
  type: 'visualization';
  title: string;
  savedObjectId: string;
  savedObjectTitle?: string;
  height: number;
  width?: SectionWidth;
  style?: SectionStyle;
  filters?: SectionFilter[];
  timeRange?: TimeRange;   // overrides the global report time range for just this visualization
  collapsed?: boolean;
  // When true: attempt to remove UI pagination and expand the table to all fetched rows.
  // Effective for UI-paginated tables (params.perPage limit). Does NOT increase the
  // aggregation bucket size — for "Top N" tables you must edit the saved object's agg size.
  showAllRows?: boolean;
}

export interface DataViewLike {
  id: string;
  title: string;
  fields: Array<{ name: string; type: string }>;
}

export interface VizSearchResult {
  id: string;
  title: string;
  type: 'visualization' | 'lens' | 'map';
}

export interface TimeRange {
  from: string;
  to: string;
}

export interface TermFilter {
  field: string;
  value: string;
}

export interface ExportRequest {
  templateId: string;
  filters?: TermFilter[];
  timeRange?: TimeRange;
}
