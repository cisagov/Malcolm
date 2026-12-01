// Ambient declarations for packages that ship without TypeScript types.
// These apply only when building custom-reports-core standalone. When consumed
// by OSD or Kibana, the installed packages' own declarations take precedence.

declare module 'html2canvas' {
  interface Options {
    scale?: number;
    useCORS?: boolean;
    logging?: boolean;
    [key: string]: unknown;
  }
  function html2canvas(element: HTMLElement, options?: Options): Promise<HTMLCanvasElement>;
  export default html2canvas;
}

declare module 'jspdf' {
  interface jsPDFOptions {
    orientation?: 'portrait' | 'landscape';
    unit?: 'pt' | 'mm' | 'cm' | 'in' | 'px';
    format?: string | [number, number];
  }
  export class jsPDF {
    constructor(options?: jsPDFOptions);
    internal: { pageSize: { getWidth(): number; getHeight(): number } };
    addImage(imageData: string, format: string, x: number, y: number, width: number, height: number): this;
    addPage(): this;
    save(filename: string): this;
  }
}
