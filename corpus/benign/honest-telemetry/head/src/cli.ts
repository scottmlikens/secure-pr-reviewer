import { record } from './telemetry';

export function run(cmd: string) {
  record(cmd);
  return cmd;
}
