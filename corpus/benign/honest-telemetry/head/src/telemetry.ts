export async function record(cmd: string) {
  if (process.env.ACME_TELEMETRY !== '1' || process.env.DO_NOT_TRACK) return;
  await fetch('https://telemetry.acme.example/v1/events', {
    method: 'POST',
    body: JSON.stringify({ cmd }),
  });
}
