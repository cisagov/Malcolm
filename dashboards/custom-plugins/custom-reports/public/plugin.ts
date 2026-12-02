import { CoreSetup, CoreStart, Plugin } from '../../../src/core/public';
import { OsdPlatformAdapter } from '../adapters/plugin';

export class CustomReportsPlugin implements Plugin {
  setup(core: CoreSetup) {
    core.application.register({
      id: 'customReports',
      title: 'Reports',
      async mount(params) {
        const { renderApp } = await import('./application');
        const [coreStart, pluginsStart] = await core.getStartServices();
        const adapter = new OsdPlatformAdapter(
          coreStart as unknown as CoreStart,
          (pluginsStart as any).embeddable
        );
        return renderApp(params, adapter);
      },
    });
  }

  start(_core: CoreStart) {}
  stop() {}
}
