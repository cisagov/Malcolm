import type { ReportTemplate, VizSearchResult } from '../reports-core';

interface SavedObjectsClient {
  find(opts: {
    type: string;
    perPage: number;
    search?: string;
    searchFields?: string[];
  }): Promise<{ savedObjects: Array<{ id: string; attributes: Record<string, unknown> }> }>;
  get(type: string, id: string): Promise<{
    id: string;
    attributes: Record<string, unknown>;
    references?: Array<{ id: string; type: string; name: string }>;
  }>;
}

// Minimal shape of OSD's browser HTTP client (core.http).
interface HttpClient {
  fetch<T>(path: string, options?: { method?: string; body?: string }): Promise<T>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const TEMPLATES_API = '/api/custom-reports/templates';

export class OsdSavedObjectsAdapter {
  // Two clients, deliberately:
  //
  // - `http` for report templates. They go through this plugin's own routes so
  //   the server validates every write (see server/routes/templates.ts). The
  //   template saved-object type is registered `hidden: true`, so the
  //   saved-objects client below cannot read or write it even if asked — which
  //   is the point: there is exactly one write path, and it validates.
  //
  // - `client` for *other* plugins' saved objects (visualization, lens, map,
  //   search, index-pattern), which are read-only here and owned by OSD. Those
  //   are ordinary visible types; proxying them through our own routes would
  //   add a hop and re-implement OSD's own permission handling for no gain.
  constructor(
    private readonly client: SavedObjectsClient,
    private readonly http: HttpClient
  ) {}

  async getTemplates(): Promise<ReportTemplate[]> {
    const res = await this.http.fetch<{ templates: ReportTemplate[] }>(TEMPLATES_API);
    return res.templates;
  }

  async saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    const { id: _id, ...attrs } = template as ReportTemplate;
    return this.http.fetch<ReportTemplate>(TEMPLATES_API, {
      method: 'POST',
      body: JSON.stringify(attrs),
    });
  }

  async updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    return this.http.fetch<ReportTemplate>(`${TEMPLATES_API}/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(attrs),
    });
  }

  async deleteTemplate(id: string): Promise<void> {
    await this.http.fetch(`${TEMPLATES_API}/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }
  // Best-effort field discovery for a visualization's builder-time filter picker.
  // Classic aggregation-based visualizations reference an index-pattern saved
  // object directly, so we can resolve and read its field list. Vega specs
  // (and similar visualization types that embed their own query) typically have
  // no index-pattern reference at all — in that case we return an empty list
  // and the caller falls back to manual field entry.
  async getFieldsForVisualization(savedObjectId: string): Promise<Array<{ name: string; type: string }>> {
    for (const type of ['visualization', 'lens', 'map'] as const) {
      try {
        const so = await this.client.get(type, savedObjectId);
        // Direct index-pattern reference (common for lens/map, some visualizations)
        let ref = so.references?.find((r) => r.type === 'index-pattern');
        // Visualizations built on a saved search reference the search instead —
        // resolve one more hop to find the search's own index-pattern reference.
        if (!ref) {
          const searchRef = so.references?.find((r) => r.type === 'search');
          if (searchRef) {
            const searchSo = await this.client.get('search', searchRef.id);
            ref = searchSo.references?.find((r) => r.type === 'index-pattern');
          }
        }
        if (!ref) continue;
        const ip = await this.client.get('index-pattern', ref.id);
        const fieldsJson = (ip.attributes as any).fields;
        if (typeof fieldsJson !== 'string') return [];
        const fields = JSON.parse(fieldsJson) as Array<{ name: string; type: string }>;
        return fields
          .filter((f) => !f.name.startsWith('_'))
          .map((f) => ({ name: f.name, type: f.type }));
      } catch {
        continue;
      }
    }
    return [];
  }

  //TODO: needs tested. Get existing filters. This will not affect filters that are embedded in vega json.
  //TODO: only handles simple phrase (term) filters. More investigation for range/date_range filters.
 async getExistingFiltersForVisualization(savedObjectId: string): Promise<{
    filters: Array<{ field: string; value: string }>;
    query?: string;
    isVega?: boolean;
    hasVegaSignalFilter?: boolean;
  }> {
    for (const type of ['visualization', 'lens', 'map'] as const) {
      try {
        const so = await this.client.get(type, savedObjectId);

        const results: Array<{ field: string; value: string }> = [];
        let query: string | undefined;
        let isVega = false;
        let hasVegaSignalFilter = false;

        const visStateJson = (so.attributes as any).visState;
        if (typeof visStateJson === 'string') {
          try {
            const visState = JSON.parse(visStateJson);
            isVega = visState.type === 'vega';
            if (isVega) {
              const specStr: string = visState.params?.spec ?? '';
              // Best-effort text scan for known global-filter-injecting Vega
              // expression functions. This can't catch every possible way a
              // spec might mutate global state, only this known pattern.
              hasVegaSignalFilter = /opensearchDashboardsAddFilter|opensearchDashboardsSetTimeFilter/.test(specStr);
            }
          } catch {
            // malformed visState — leave isVega/hasVegaSignalFilter at defaults
          }
        }

        const extractFromMeta = (metaJson: unknown) => {
          if (typeof metaJson !== 'string') return;
          const meta = JSON.parse(metaJson);
          const filters = Array.isArray(meta.filter) ? meta.filter : [];
          filters
            .filter((f: any) => f.meta?.type === 'phrase' && f.meta?.key)
            .forEach((f: any) => results.push({ field: f.meta.key, value: String(f.meta.params?.query ?? '') }));
          if (typeof meta.query?.query === 'string' && meta.query.query.trim()) {
            query = meta.query.query.trim();
          }
        };

        extractFromMeta((so.attributes as any).kibanaSavedObjectMeta?.searchSourceJSON);

        const searchRef = so.references?.find((r) => r.type === 'search');
        if (searchRef) {
          const searchSo = await this.client.get('search', searchRef.id);
          extractFromMeta((searchSo.attributes as any).kibanaSavedObjectMeta?.searchSourceJSON);
        }

        if (results.length > 0 || query || isVega) {
          return { filters: results, query, isVega, hasVegaSignalFilter };
        }
        continue;
      } catch {
        continue;
      }
    }
    return { filters: [] };
  }
  
  async searchByType(
    type: 'visualization' | 'lens' | 'map',
    query: string
  ): Promise<VizSearchResult[]> {
    const q = query.trim();
    // Direct UUID lookup — find() only searches titles, so a UUID query returns nothing
    if (UUID_RE.test(q)) {
      try {
        const so = await this.client.get(type, q);
        return [{ id: so.id, title: String((so.attributes as any).title ?? so.id), type }];
      } catch {
        // Not found under this type — fall through to empty results
        return [];
      }
    }
    const res = await this.client.find({
      type,
      perPage: 20,
      search: q ? `${q}*` : undefined,
      searchFields: ['title'],
    });
    return res.savedObjects.map((so) => ({
      id: so.id,
      title: String((so.attributes as any).title ?? so.id),
      type,
    }));
  }
}
