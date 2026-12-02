import type { IPlatformAdapter, ReportTemplate, DataViewLike, VizSearchResult, SectionFilter, TimeRange } from '../reports-core';
import { OsdSavedObjectsAdapter } from './saved_objects';

export class OsdPlatformAdapter implements IPlatformAdapter {
  private readonly savedObjects: OsdSavedObjectsAdapter;
  private readonly embeddableStart: any;

  constructor(
    core: {
      savedObjects: { client: ConstructorParameters<typeof OsdSavedObjectsAdapter>[0] };
      // Report templates are written through this plugin's own HTTP routes so
      // the server validates them; see OsdSavedObjectsAdapter's constructor.
      http: ConstructorParameters<typeof OsdSavedObjectsAdapter>[1];
    },
    embeddableStart: any
  ) {
    this.savedObjects = new OsdSavedObjectsAdapter(core.savedObjects.client, core.http);
    this.embeddableStart = embeddableStart;
  }

  getTemplates(): Promise<ReportTemplate[]> {
    return this.savedObjects.getTemplates();
  }

  saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    return this.savedObjects.saveTemplate(template);
  }

  updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    return this.savedObjects.updateTemplate(id, attrs);
  }

  deleteTemplate(id: string): Promise<void> {
    return this.savedObjects.deleteTemplate(id);
  }

  async resolveDataView(_id: string): Promise<DataViewLike> {
    throw new Error('resolveDataView not yet implemented for OSD adapter');
  }

  async renderVisualization(savedObjectId: string, container: HTMLElement, timeRange: TimeRange, filters: TermFilter[] = [], showAllRows = false): Promise<void> {
    // Malcolm and other dashboards mix 'visualization', 'lens', and 'map' saved object
    // types. Try each factory in turn — the wrong factory returns an ErrorEmbeddable
    // (type === 'error') rather than rejecting, so we check and continue to the next.
    const typesToTry = ['visualization', 'lens', 'map'] as const;

    // Convert TermFilter[] to OSD match_phrase filter objects
    const osdFilters = filters
      .filter((f) => !!f.field) // defensive: never send a filter with no field to OSD
      .map((f) => {
        if (f.type === 'term') {
          return {
            meta: {
              alias: null,
              negate: false,
              disabled: false,
              type: 'phrase' as const,
              key: f.field,
              params: { query: f.value },
            },
            query: { match_phrase: { [f.field]: { query: f.value } } },
          };
        }

        // range and date_range share the same OSD filter shape — OpenSearch's
        // range query accepts date-math strings (now-7d, now/d) identically to
        // numeric bounds, so no separate handling is needed here.
        const bounds =
          f.type === 'range'
            ? { ...(f.min ? { gte: f.min } : {}), ...(f.max ? { lte: f.max } : {}) }
            : { ...(f.from ? { gte: f.from } : {}), ...(f.to ? { lte: f.to } : {}) };

        return {
          meta: {
            alias: null,
            negate: false,
            disabled: false,
            type: 'range' as const,
            key: f.field,
            params: bounds,
          },
          query: { range: { [f.field]: bounds } },
        };
      });

    for (const type of typesToTry) {
      const factory = this.embeddableStart?.getEmbeddableFactory(type);
      if (!factory) continue;

      //diableTriggers - temporary workaround to ensure embeddable visualizations do not allow the user to select filters from there.
      //currently, they are thrown into global filters that affect some other visualizations.
      //TODO: Find a way to allow this but only add the filters to our individual filter area.
      const embeddable = await factory.createFromSavedObject(savedObjectId, {
        id: savedObjectId,
        timeRange,
        filters: osdFilters,
        query: { query: '', language: 'kuery' },
        disableTriggers: true,
      });
      if ((embeddable as any).type === 'error' || (embeddable as any).error !== undefined) {
        continue;
      }

      embeddable.render(container);
      (container as any).__smart_embeddable__ = embeddable;

      if (showAllRows) {
        // Best-effort: patch the internal VisualizeEmbeddable's vis.params to remove
        // UI pagination. Works for legacy aggregation-based data tables (visState.type
        // === 'table') where all rows are already fetched but shown N-per-page.
        // Does NOT increase the aggregation bucket size — for "Top N" tables the
        // saved object's terms agg.params.size must be increased separately.
        requestAnimationFrame(() => {
          const emb = embeddable as any;
          const params = emb?.vis?.params;
          if (params?.perPage !== undefined) {
            params.perPage = 10000;
            emb.reload?.();
          }

          // Inject scoped CSS that overrides OSD's internal height:100% / overflow:hidden
          // wrappers so the table can grow beyond the container bounds. Scoped to this
          // specific container via a unique attribute to avoid affecting other vizzes.
          // Note: CSS !important beats inline styles (W3C spec), so this handles the
          // EuiDataGrid intermediate div with inline style="height:100%;overflow:hidden".
          const uid = `sr-sar-${savedObjectId.replace(/[^a-z0-9]/gi, '').slice(0, 12)}`;
          container.setAttribute('data-sr-all-rows', uid);
          const styleEl = document.createElement('style');
          styleEl.textContent = `
            [data-sr-all-rows="${uid}"] .visWrapper,
            [data-sr-all-rows="${uid}"] .visChart,
            [data-sr-all-rows="${uid}"] [class*="visWrapper"],
            [data-sr-all-rows="${uid}"] [class*="visChart"],
            [data-sr-all-rows="${uid}"] [class*="tableVis"],
            [data-sr-all-rows="${uid}"] .osdDocTable {
              height: auto !important;
              overflow: visible !important;
            }
            [data-sr-all-rows="${uid}"] .euiDataGrid__content,
            [data-sr-all-rows="${uid}"] .euiDataGrid__overflow,
            [data-sr-all-rows="${uid}"] .euiDataGrid__verticalScroll {
              height: auto !important;
              overflow: visible !important;
              max-height: none !important;
            }
            [data-sr-all-rows="${uid}"] .euiDataGrid__virtualized {
              overflow: visible !important;
            }
          `;
          container.appendChild(styleEl);
        });
      }

      return;
    }

    throw new Error(`Visualization not found: ${savedObjectId}`);
  }

  async searchVisualizations(query: string): Promise<VizSearchResult[]> {
    const types = ['visualization', 'lens', 'map'] as const;
    const batches = await Promise.all(
      types.map((type) => this.savedObjects.searchByType(type, query))
    );
    return batches.flat();
  }

  async getVisualizationFields(savedObjectId: string): Promise<DataViewLike['fields']> {
    return this.savedObjects.getFieldsForVisualization(savedObjectId);
  }

  async getExistingFiltersForVisualization(savedObjectId: string): Promise<{
    filters: Array<{ field: string; value: string }>;
    query?: string;
    isVega?: boolean;
    hasVegaSignalFilter?: boolean;
  }> {
    return this.savedObjects.getExistingFiltersForVisualization(savedObjectId);
  }
}