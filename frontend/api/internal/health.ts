import { proxyInternalGet } from '../_internalProxy.js';

export async function GET(request: Request): Promise<Response> {
  return proxyInternalGet(request, '/health');
}
