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
      // hidden: true is a security boundary, not a cosmetic choice.
      //
      // OSD builds the client behind its generic /api/saved_objects/* routes
      // with allowedTypes = visible types only, and SavedObjectsRepository
      // checks _allowedTypes on every create/update/get/find. So a hidden type
      // is unreachable there, and only a client explicitly constructed with
      // includedHiddenTypes can touch it — which is what the route context
      // below provides.
      //
      // That is what makes the validation in routes/templates.ts
      // unbypassable. Without it, anyone with a session cookie could POST
      // straight to /api/saved_objects/smart_report_template and store a
      // template the validator never saw — including an <img src> the
      // inline-data-URL allow-list exists to reject.
      //
      // Cost of this choice: hidden types do not appear in Saved Objects
      // management. `management.importableAndExportable` was already unset
      // (it defaults to false), so these templates were never in OSD's
      // export/import UI anyway; this plugin's own API is the documented way
      // to move them between clusters.
      hidden: true,
      namespaceType: 'single',
      mappings: {
        // dynamic: false — `sections` and `style` are opaque user-authored
        // JSON and must not be indexed field-by-field. A template can carry
        // hundreds of sections with arbitrary style keys; indexing them would
        // map an unbounded number of fields into .kibana and risk a mapping
        // explosion. Validating that content is routes/templates.ts's job,
        // not the mapping's.
        dynamic: false,
        properties: {
          title: { type: 'text' },
          description: { type: 'text' },
          comparisonEnabled: { type: 'boolean' },
        },
      },
    });

    // A saved-objects client, scoped to the calling user, that can see the
    // hidden type. Registered under this plugin's own context name because
    // core's `core` context is registered with a private Symbol and cannot be
    // overridden by a plugin.
    //
    // getScopedClient lives on the *start* contract, so it is reached through
    // core.getStartServices() rather than the setup contract directly. The
    // provider runs per request, by which time start has resolved.
    //
    // This grants no extra privilege: the client derives from the incoming
    // request, so the caller's own permissions still apply. It widens only
    // which saved-object *types* are addressable, not who may address them.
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
