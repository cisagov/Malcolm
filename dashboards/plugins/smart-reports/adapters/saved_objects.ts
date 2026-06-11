import type { ReportTemplate } from '../reports-core';

const SAVED_OBJECT_TYPE = 'smart_report_template';

interface SavedObjectsClient {
  find(opts: { type: string; perPage: number }): Promise<{ savedObjects: Array<{ id: string; attributes: Record<string, unknown> }> }>;
  create(type: string, attributes: Record<string, unknown>): Promise<{ id: string; attributes: Record<string, unknown> }>;
  update(type: string, id: string, attributes: Record<string, unknown>): Promise<{ id: string; attributes: Record<string, unknown> }>;
  delete(type: string, id: string): Promise<void>;
}

export class OsdSavedObjectsAdapter {
  constructor(private readonly client: SavedObjectsClient) {}

  async getTemplates(): Promise<ReportTemplate[]> {
    const res = await this.client.find({ type: SAVED_OBJECT_TYPE, perPage: 100 });
    return res.savedObjects.map((so) => ({ id: so.id, ...(so.attributes as Omit<ReportTemplate, 'id'>) }));
  }

  async saveTemplate(template: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    const { id: _id, ...attrs } = template as ReportTemplate;
    const so = await this.client.create(SAVED_OBJECT_TYPE, attrs as Record<string, unknown>);
    return { id: so.id, ...(so.attributes as Omit<ReportTemplate, 'id'>) };
  }

  async updateTemplate(id: string, attrs: Omit<ReportTemplate, 'id'>): Promise<ReportTemplate> {
    const so = await this.client.update(SAVED_OBJECT_TYPE, id, attrs as Record<string, unknown>);
    return { id: so.id, ...(so.attributes as Omit<ReportTemplate, 'id'>) };
  }

  async deleteTemplate(id: string): Promise<void> {
    await this.client.delete(SAVED_OBJECT_TYPE, id);
  }
}
