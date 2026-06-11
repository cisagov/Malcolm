import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters } from '../../../src/core/public';
import type { IPlatformAdapter } from '../reports-core';
import { ReportEditor } from '../reports-core';

export function renderApp(params: AppMountParameters, adapter: IPlatformAdapter) {
  ReactDOM.render(<ReportEditor adapter={adapter} />, params.element);
  return () => ReactDOM.unmountComponentAtNode(params.element);
}
