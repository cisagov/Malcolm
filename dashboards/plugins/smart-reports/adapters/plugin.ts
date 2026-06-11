import type { IPlatformAdapter, ReportTemplate, DataViewLike } from '../reports-core';
import { OsdSavedObjectsAdapter } from './saved_objects';

export class OsdPlatformAdapter implements IPlatformAdapter {
  private readonly savedObjects: OsdSavedObjectsAdapter;
  private readonly embeddableStart: any;

  constructor(
    core: { savedObjects: { client: ConstructorParameters<typeof OsdSavedObjectsAdapter>[0] } },
    embeddableStart: any
  ) {
    this.savedObjects = new OsdSavedObjectsAdapter(core.savedObjects.client);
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

  async renderVisualization(savedObjectId: string, container: HTMLElement): Promise<void> {
    const factory = this.embeddableStart?.getEmbeddableFactory('visualization');
    if (!factory) {
      container.innerHTML = '<em style="color:#888">visualization factory not available</em>';
      return;
    }
    const embeddable = await factory.createFromSavedObject(savedObjectId, {
      id: savedObjectId,
      timeRange: { from: 'now-24h', to: 'now' },
      filters: [],
      query: { query: '', language: 'kuery' },
    });
    embeddable.render(container);
    // stash for cleanup in SectionRenderer's useEffect teardown
    (container as any).__smart_embeddable__ = embeddable;
  }
}
