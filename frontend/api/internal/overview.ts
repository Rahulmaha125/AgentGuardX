import { proxyInternalGet } from '../_internalProxy.js';

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const eco = url.searchParams.get('ecosystem');
  if (eco !== null && eco.trim() !== '' && eco.trim() !== 'internal') {
    return new Response(
      JSON.stringify({
        status: 'invalid_ecosystem_context',
        detail: 'This endpoint serves internal ecosystem data only.',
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
  const orgId = url.searchParams.get('organization_id');
  if (orgId !== null && orgId.trim() !== '') {
    return new Response(
      JSON.stringify({
        status: 'invalid_ecosystem_context',
        detail: 'organization_id is not permitted on the internal proxy endpoint.',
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

  const params = new URLSearchParams({
    ecosystem: 'internal',
    include_registered: 'false',
  });
  return proxyInternalGet(request, '/api/v1/ecosystem/overview', { params });
}
