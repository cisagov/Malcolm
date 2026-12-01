import type { ReportTemplate, ReportSection, FilterField, ReportStyle, SectionStyle, SectionWidth, BorderSides, SectionFilter, TimeRange } from '../types';

const VALID_WIDTHS: SectionWidth[] = ['full', 'half', 'third'];
function parseWidth(v: unknown): SectionWidth | undefined {
  return VALID_WIDTHS.includes(v as SectionWidth) ? (v as SectionWidth) : undefined;
}

// An image section's src goes straight into <img src={...}>, so restrict it to
// the self-contained inline data URL that ImageSection is documented to hold.
// Without this, a stored template could point at an attacker-controlled URL,
// which loads on every view and leaks each viewer's IP and the fact they opened
// that report — and the same unchecked string becomes executable if it is ever
// reused in an href or a CSS url(). An allow-list of image subtypes is used
// rather than a deny-list so that data:text/html and data:image/svg+xml (which
// can carry script) are both excluded by construction.
const INLINE_IMAGE_DATA_URL_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|avif|bmp);base64,[A-Za-z0-9+/]+=*$/i;

function isInlineImageDataUrl(v: string): boolean {
  return INLINE_IMAGE_DATA_URL_RE.test(v);
}

function parseSectionFilters(sec: Record<string, unknown>): SectionFilter[] | undefined {
  const raw = sec.filters;
  if (!Array.isArray(raw)) return undefined;
  const filters: SectionFilter[] = raw.map((f: unknown, i: number) => {
    if (typeof f !== 'object' || f === null) throw new Error(`filters[${i}] must be an object`);
    const rf = f as Record<string, unknown>;
    if (typeof rf.field !== 'string' || !rf.field) throw new Error(`filters[${i}].field must be a non-empty string`);
    const type = rf.type ?? 'term';
    if (type === 'term') {
      if (typeof rf.value !== 'string') throw new Error(`filters[${i}] (term) must have a "value" string`);
      return { field: rf.field, type: 'term', value: rf.value };
    }
    if (type === 'range') {
      return {
        field: rf.field,
        type: 'range',
        min: typeof rf.min === 'string' ? rf.min : undefined,
        max: typeof rf.max === 'string' ? rf.max : undefined,
      };
    }
    if (type === 'date_range') {
      return {
        field: rf.field,
        type: 'date_range',
        from: typeof rf.from === 'string' ? rf.from : undefined,
        to: typeof rf.to === 'string' ? rf.to : undefined,
      };
    }
    throw new Error(`filters[${i}].type must be "term", "range", or "date_range"`);
  });
  return filters.length > 0 ? filters : undefined;
}


// individual vis filter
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
// global filter
function parseFilterField(raw: unknown, i: number): FilterField {
  if (typeof raw !== 'object' || raw === null) throw new Error(`filterFields[${i}] must be an object`);
  const f = raw as Record<string, unknown>;
  if (typeof f.field !== 'string' || !f.field) throw new Error(`filterFields[${i}].field must be a non-empty string`);
  const type = f.type ?? 'term';
  if (type === 'term') {
    return { field: f.field, type: 'term', value: typeof f.value === 'string' ? f.value : '' };
  }
  if (type === 'range') {
    return { field: f.field, type: 'range', min: typeof f.min === 'string' ? f.min : undefined, max: typeof f.max === 'string' ? f.max : undefined };
  }
  if (type === 'date_range') {
    return { field: f.field, type: 'date_range', from: typeof f.from === 'string' ? f.from : undefined, to: typeof f.to === 'string' ? f.to : undefined };
  }
  throw new Error(`filterFields[${i}].type must be "term", "range", or "date_range"`);
}

function parseTimeRange(sec: Record<string, unknown>): TimeRange | undefined {
  const raw = sec.timeRange;
  if (!raw || typeof raw !== 'object') return undefined;
  const tr = raw as Record<string, unknown>;
  if (typeof tr.from !== 'string' || typeof tr.to !== 'string') return undefined;
  return { from: tr.from, to: tr.to };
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
        savedObjectTitle: typeof sec.savedObjectTitle === 'string' ? sec.savedObjectTitle : undefined,
        height: typeof sec.height === 'number' ? sec.height : 300,
        width: parseWidth(sec.width),
        style: parseSectionStyle(sec),
        filters: parseSectionFilters(sec),
        timeRange: parseTimeRange(sec),
        showAllRows: sec.showAllRows === true ? true : undefined,
      };
    }
    if (sec.type === 'pagebreak') {
      return { type: 'pagebreak' };
    }
    if (sec.type === 'image') {
      if (typeof sec.src !== 'string' || !sec.src) throw new Error(`sections[${i}].src must be a non-empty string`);
      if (!isInlineImageDataUrl(sec.src)) {
        throw new Error(
          `sections[${i}].src must be an inline image data URL (data:image/<png|jpeg|gif|webp|avif|bmp>;base64,...)`
        );
      }
      return {
        type: 'image',
        src: sec.src,
        alt: typeof sec.alt === 'string' ? sec.alt : undefined,
        width: parseWidth(sec.width),
        style: parseSectionStyle(sec),
      };
    }
    throw new Error(`sections[${i}].type must be "text", "visualization", or "pagebreak"`);
  });

  const filterFields: FilterField[] = Array.isArray(t.filterFields)
    ? t.filterFields.map((f, i) => parseFilterField(f, i))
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
