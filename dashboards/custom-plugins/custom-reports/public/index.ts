import { CustomReportsPlugin } from './plugin';
import { BUILD_VERSION } from './build-version';

export const buildVersion = BUILD_VERSION;

export function plugin() {
  return new CustomReportsPlugin();
}
