import { defineRoutes } from './routes/export_pdf';

// Inline stubs for OSD server types — avoids pulling in the OSD source tree at compile time.
interface OsdCoreSetup {
  http: { createRouter(): any };
  savedObjects: {
    registerType(opts: {
      name: string;
      hidden: boolean;
      namespaceType: string;
      mappings: unknown;
    }): void;
  };
}

export class SmartReportsServerPlugin {
  setup(core: OsdCoreSetup) {
    core.savedObjects.registerType({
      name: 'smart_report_template',
      hidden: false,
      namespaceType: 'single',
      mappings: {
        dynamic: false,
        properties: {
          title: { type: 'text' },
          description: { type: 'text' },
          comparisonEnabled: { type: 'boolean' },
        },
      },
    });

    const router = core.http.createRouter();
    defineRoutes(router);
  }

  start(_core: unknown) {}
  stop() {}
}
