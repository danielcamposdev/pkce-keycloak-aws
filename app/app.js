// Authorization Code + PKCE sem bibliotecas, para deixar cada etapa visível.
const BASE = location.origin + '/auth/realms/estudo-pkce/protocol/openid-connect';
const CLIENT_ID = 'spa-pkce';
const REDIRECT_URI = location.origin + '/';

const $ = id => document.getElementById(id);
const show = (id, v) => { $(id).textContent = typeof v === 'string' ? v : JSON.stringify(v, null, 2); };

// --- PKCE (RFC 7636) ---

const base64url = bytes => btoa(String.fromCharCode(...bytes))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));

// crypto.subtle só existe em contexto seguro: HTTPS ou localhost.
async function challengeFor(verifier) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(hash));
}

// Decodifica o conteúdo do JWT apenas para exibição. Não valida a assinatura.
function decode(jwt) {
  const part = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(part), c => c.charCodeAt(0))));
}

// --- Etapas 1 e 2: gerar os valores e pedir autorização ---

let idToken = null;
let code = null;

function authUrl(attempt) {
  return BASE + '/auth?' + new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: 'openid profile email',
    state: attempt.state,
    nonce: attempt.nonce,
    code_challenge: attempt.challenge,
    code_challenge_method: 'S256',
  });
}

function showAttempt(attempt) {
  show('s1', {
    code_verifier: attempt.verifier,
    code_challenge: attempt.challenge,
    state: attempt.state,
    nonce: attempt.nonce,
  });
  show('s2', authUrl(attempt));
  $('login').disabled = false;
}

// O sessionStorage guarda a tentativa durante o redirecionamento para o Keycloak.
const loadAttempt = () => JSON.parse(sessionStorage.getItem('pkce') || 'null');

$('gen').onclick = async () => {
  const attempt = { verifier: random(), state: random(), nonce: random() };
  attempt.challenge = await challengeFor(attempt.verifier);
  sessionStorage.setItem('pkce', JSON.stringify(attempt));
  showAttempt(attempt);
};

$('login').onclick = () => location.assign(authUrl(loadAttempt()));

// --- Etapas 4 e 5: trocar o code pelos tokens ---

async function exchange(verifier) {
  $('ok').disabled = $('bad').disabled = true;
  const attempt = loadAttempt();
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: CLIENT_ID,
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
  });
  try {
    const res = await fetch(BASE + '/token', { method: 'POST', body });
    const data = await res.json();
    show('s4', { requisicao: Object.fromEntries(body), status: res.status, resposta: data });
    sessionStorage.removeItem('pkce');
    if (!res.ok) return;

    const claims = decode(data.id_token);
    if (claims.nonce !== attempt.nonce) {
      show('s5', 'nonce diferente: tokens rejeitados.');
      return;
    }
    idToken = data.id_token;
    show('s5', { id_token: claims, access_token: decode(data.access_token) });
    $('logout').disabled = false;
  } catch (e) {
    show('s4', 'Falha na troca: ' + e.message);
  }
}

$('ok').onclick = () => exchange(loadAttempt().verifier);
$('bad').onclick = () => exchange(random());

$('reset').onclick = () => {
  sessionStorage.removeItem('pkce');
  location.assign(REDIRECT_URI);
};

$('logout').onclick = () => location.assign(BASE + '/logout?' + new URLSearchParams({
  id_token_hint: idToken,
  post_logout_redirect_uri: REDIRECT_URI,
}));

// --- Etapa 3: tratar o retorno do Keycloak ---

const saved = loadAttempt();
if (saved) showAttempt(saved);

const query = new URLSearchParams(location.search);
if (query.has('code') || query.has('error')) {
  history.replaceState(null, '', REDIRECT_URI); // tira o code da barra de endereço
  if (!saved || query.get('state') !== saved.state) {
    show('s3', 'state inválido: resposta rejeitada.');
  } else if (query.has('error')) {
    show('s3', { error: query.get('error'), descricao: query.get('error_description') });
  } else {
    code = query.get('code');
    show('s3', { code, state: query.get('state'), state_confere: true });
    $('login').disabled = true;
    $('ok').disabled = $('bad').disabled = false;
  }
}
