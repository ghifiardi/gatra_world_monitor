// The production watch has a dedicated reader. Never fall back to the shared
// gatra-data key when federation fails, or use a token supplied by the browser.
const audience = '//iam.googleapis.com/projects/41039286660/locations/global/workloadIdentityPools/gatra-watch-prod/providers/vercel';

export async function exchangeWatchToken(subjectToken) {
  if (!subjectToken) throw new Error('Missing workload identity');
  const response = await fetch('https://sts.googleapis.com/v1/token', {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      audience, subjectToken,
      grantType: 'urn:ietf:params:oauth:grant-type:token-exchange',
      requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:jwt',
      scope: 'https://www.googleapis.com/auth/cloud-platform',
    }),
  });
  if (!response.ok) throw new Error('Google STS HTTP ' + response.status);
  const data = await response.json();
  if (typeof data.access_token !== 'string' || !data.access_token) throw new Error('Missing Google access token');
  return data.access_token;
}

export async function productionWatchToken() {
  if (process.env.VERCEL_ENV !== 'production') throw new Error('Production deployment required');
  const { getVercelOidcToken } = await import('@vercel/oidc');
  return exchangeWatchToken(await getVercelOidcToken());
}
