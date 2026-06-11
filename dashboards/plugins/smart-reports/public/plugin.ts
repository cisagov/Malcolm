import { CoreSetup, CoreStart, Plugin } from '../../../src/core/public';
import { OsdPlatformAdapter } from '../adapters/plugin';

export class SmartReportsPlugin implements Plugin {
  setup(core: CoreSetup) {
    core.application.register({
      id: 'smartReports',
      title: 'Smart Reports',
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
