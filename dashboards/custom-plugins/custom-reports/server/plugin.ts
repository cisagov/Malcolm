import { defineRoutes } from './routes/export_pdf';
import { defineTemplateRoutes } from './routes/templates';
import { SAVED_OBJECT_TYPE } from './saved_object_type';

// Inline stubs for OSD server types — avoids pulling in the OSD source tree at compile time.
interface OsdCoreSetup {
  http: {
    createRouter(): any;
    // Bound to this plugin's own opaqueId by OSD, so the registered name lives
    // in the plugin's namespace; `core` itself is registered under a private
    // Symbol and cannot be replaced from here.
    registerRouteHandlerContext(contextName: string, provider: (...args: any[]) => any): void;
  };
  savedObjects: {
    registerType(opts: {
      name: string;
      hidden: boolean;
      namespaceType: string;
      mappings: unknown;
    }): void;
  };
  // On the setup *context* object, not a third setup() argument: OSD calls
  // plugin.setup(setupContext, plugins) only.
  getStartServices(): Promise<[OsdCoreStart, ...unknown[]]>;
}

interface OsdCoreStart {
  savedObjects: {
    getScopedClient(request: unknown, opts?: { includedHiddenTypes?: string[] }): unknown;
  };
}

export class CustomReportsServerPlugin {
  setup(core: OsdCoreSetup, _plugins?: unknown) {
    core.savedObjects.registerType({
      name: SAVED_OBJECT_TYPE,
      // A security boundary, not cosmetic: OSD's generic /api/saved_objects/*
      // routes use a client whose allowedTypes covers visible types only, so
      // hiding the type is what makes the validation in routes/templates.ts
      // unbypassable. Without it anyone with a session cookie can POST a
      // template the validator never saw. Only a client built with
      // includedHiddenTypes reaches it — see the route context below.
      //
      // Costs nothing that worked: hidden types are absent from Saved Objects
      // management, but management.importableAndExportable was already unset,
      // so these were never in the export/import UI either.
      hidden: true,
      namespaceType: 'single',
      mappings: {
        // sections and style are opaque user-authored JSON. A template can
        // carry hundreds of sections with arbitrary style keys, so indexing
        // them field-by-field risks a mapping explosion in .kibana.
        dynamic: false,
        properties: {
          title: { type: 'text' },
          description: { type: 'text' },
          comparisonEnabled: { type: 'boolean' },
        },
      },
    });

    // Scoped to the calling user, but able to see the hidden type. Registered
    // under the plugin's own context name because core's `core` context uses a
    // private Symbol and cannot be overridden. getScopedClient is on the start
    // contract, hence getStartServices() inside the per-request provider.
    //
    // Grants no extra privilege — the client derives from the request, so the
    // caller's permissions still apply. It widens which types are addressable,
    // not who may address them.
    core.http.registerRouteHandlerContext('customReports', async (_context: any, request: any) => {
      const [coreStart] = await core.getStartServices();
      return {
        savedObjectsClient: coreStart.savedObjects.getScopedClient(request, {
          includedHiddenTypes: [SAVED_OBJECT_TYPE],
        }),
      };
    });

    const router = core.http.createRouter();
    defineRoutes(router);
    defineTemplateRoutes(router);
  }

  start(_core: OsdCoreStart) {}
  stop() {}
}
