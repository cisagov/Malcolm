import type { ReportTemplate, ReportSection, FilterField } from '../types';

export function validateTemplate(raw: unknown): ReportTemplate {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('Template must be a JSON object');
  }
  const t = raw as Record<string, unknown>;

  if (typeof t.title !== 'string' || !t.title) {
    throw new Error('Template must have a non-empty "title" string');
  }
  if (!Array.isArray(t.sections)) {
    throw new Error('Template must have a "sections" array');
  }

  const sections: ReportSection[] = t.sections.map((s: unknown, i: number) => {
    if (typeof s !== 'object' || s === null) throw new Error(`sections[${i}] must be an object`);
    const sec = s as Record<string, unknown>;
    if (sec.type === 'text') {
      if (typeof sec.content !== 'string') throw new Error(`sections[${i}].content must be a string`);
      return { type: 'text', content: sec.content };
    }
    if (sec.type === 'visualization') {
      if (typeof sec.savedObjectId !== 'string') throw new Error(`sections[${i}].savedObjectId must be a string`);
      return {
        type: 'visualization',
        title: String(sec.title ?? ''),
        savedObjectId: sec.savedObjectId,
        height: typeof sec.height === 'number' ? sec.height : 300,
      };
    }
    throw new Error(`sections[${i}].type must be "text" or "visualization"`);
  });

  const filterFields: FilterField[] = Array.isArray(t.filterFields)
    ? (t.filterFields as FilterField[])
    : [];

  return {
    id: typeof t.id === 'string' ? t.id : '',
    title: t.title,
    description: typeof t.description === 'string' ? t.description : undefined,
    filterFields,
    comparisonEnabled: Boolean(t.comparisonEnabled),
    sections,
  };
}
