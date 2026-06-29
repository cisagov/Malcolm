import type { ReportTemplate, ReportSection, FilterField, ReportStyle, SectionStyle, SectionWidth, BorderSides } from '../types';

const VALID_WIDTHS: SectionWidth[] = ['full', 'half', 'third'];
function parseWidth(v: unknown): SectionWidth | undefined {
  return VALID_WIDTHS.includes(v as SectionWidth) ? (v as SectionWidth) : undefined;
}

function parseSectionStyle(sec: Record<string, unknown>): SectionStyle | undefined {
  const raw = sec.style;
  if (!raw || typeof raw !== 'object') return undefined;
  const s = raw as Record<string, unknown>;
  const style: SectionStyle = {};
  const VALID_SIDES: BorderSides[] = ['left', 'right', 'left-right', 'top', 'bottom', 'all'];
  if (typeof s.bg === 'string') style.bg = s.bg;
  if (typeof s.borderColor === 'string') style.borderColor = s.borderColor;
  if (VALID_SIDES.includes(s.borderSides as BorderSides)) style.borderSides = s.borderSides as BorderSides;
  if (typeof s.fontFamily === 'string') style.fontFamily = s.fontFamily;
  if (typeof s.fontSize === 'number') style.fontSize = s.fontSize;
  if (s.fontWeight === 'bold') style.fontWeight = 'bold';
  if (s.fontStyle === 'italic') style.fontStyle = 'italic';
  return Object.keys(style).length > 0 ? style : undefined;
}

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
      return { type: 'text', content: sec.content, width: parseWidth(sec.width), style: parseSectionStyle(sec) };
    }
    if (sec.type === 'visualization') {
      if (typeof sec.savedObjectId !== 'string') throw new Error(`sections[${i}].savedObjectId must be a string`);
      return {
        type: 'visualization',
        title: String(sec.title ?? ''),
        savedObjectId: sec.savedObjectId,
        height: typeof sec.height === 'number' ? sec.height : 300,
        width: parseWidth(sec.width),
        style: parseSectionStyle(sec),
        showAllRows: sec.showAllRows === true ? true : undefined,
      };
    }
    throw new Error(`sections[${i}].type must be "text" or "visualization"`);
  });

  const filterFields: FilterField[] = Array.isArray(t.filterFields)
    ? (t.filterFields as FilterField[])
    : [];

  const rawStyle = t.style && typeof t.style === 'object' ? (t.style as Record<string, unknown>) : null;
  const style: ReportStyle | undefined = rawStyle
    ? {
        headerBg: typeof rawStyle.headerBg === 'string' ? rawStyle.headerBg : undefined,
        footerBg: typeof rawStyle.footerBg === 'string' ? rawStyle.footerBg : undefined,
        contentBg: typeof rawStyle.contentBg === 'string' ? rawStyle.contentBg : undefined,
        textColor: typeof rawStyle.textColor === 'string' ? rawStyle.textColor : undefined,
        accentColor: typeof rawStyle.accentColor === 'string' ? rawStyle.accentColor : undefined,
        contentPadding: typeof rawStyle.contentPadding === 'number' ? rawStyle.contentPadding : undefined,
        sectionSpacing: typeof rawStyle.sectionSpacing === 'number' ? rawStyle.sectionSpacing : undefined,
      }
    : undefined;

  return {
    id: typeof t.id === 'string' ? t.id : '',
    title: t.title,
    description: typeof t.description === 'string' ? t.description : undefined,
    filterFields,
    comparisonEnabled: Boolean(t.comparisonEnabled),
    sections,
    style,
  };
}
