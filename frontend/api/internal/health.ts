import { proxyInternalGet } from '../_internalProxy';

export async function GET(request: Request): Promise<Response> {
  return proxyInternalGet(request, '/health');
}
