import { buildInternalAuditQuery, proxyInternalGet } from '../../_internalProxy.js';

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const parsed = buildInternalAuditQuery(url);
  if (!parsed.ok) {
    return new Response(
      JSON.stringify({
        status: 'invalid_request',
        detail: parsed.detail,
      }),
      {
        status: 400,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        },
      },
    );
  }

  return proxyInternalGet(request, '/api/v1/audit/events', {
    params: parsed.params,
    injectDemoKey: true,
  });
}
