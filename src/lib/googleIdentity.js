/**
 * Sanad (سند) — Official Google Identity Services (GIS) Loader
 * Never stores client secrets or fabricates tokens.
 * Passes the signed Google ID token JWT strictly to POST /api/auth/google for server RS256 JWKS verification.
 */

let gsiPromise = null;

export function loadGoogleIdentityScript() {
  if (typeof window === 'undefined') return Promise.reject(new Error('No window'));
  if (window.google?.accounts?.id) return Promise.resolve();
  if (gsiPromise) return gsiPromise;
  gsiPromise = new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      gsiPromise = null;
      reject(new Error('Failed to load Google Identity Services'));
    };
    document.head.appendChild(script);
  });
  return gsiPromise;
}

export async function mountGoogleSignInButton(containerEl, clientId, onCredential) {
  if (!containerEl || !clientId) return false;
  await loadGoogleIdentityScript();
  window.google.accounts.id.initialize({
    client_id: clientId,
    callback: (response) => {
      if (response?.credential) onCredential(response.credential);
    },
  });
  containerEl.innerHTML = '';
  window.google.accounts.id.renderButton(containerEl, {
    theme: 'outline',
    size: 'large',
    shape: 'pill',
    text: 'signin_with',
    width: 280,
  });
  return true;
}
