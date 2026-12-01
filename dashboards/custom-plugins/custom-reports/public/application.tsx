import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters } from '../../../src/core/public';
import type { IPlatformAdapter } from '../reports-core';
import { ReportEditor } from '../reports-core';

export function renderApp(params: AppMountParameters, adapter: IPlatformAdapter) {
  // Measure where OSD naturally placed our mount point in normal flow
  // *before* switching it to fixed positioning — this correctly accounts for
  // however many header/breadcrumb bars this OSD build stacks, without
  // hardcoding a selector or guessing a height.
  const topOffset = params.element.getBoundingClientRect().top;

  params.element.style.position = 'fixed';
  params.element.style.top = `${topOffset}px`;
  params.element.style.left = '0';
  params.element.style.right = '0';
  params.element.style.bottom = '0';
  params.element.style.display = 'flex';
  params.element.style.flexDirection = 'column';
  params.element.style.overflow = 'hidden';

  ReactDOM.render(<ReportEditor adapter={adapter} />, params.element);
  return () => ReactDOM.unmountComponentAtNode(params.element);
}