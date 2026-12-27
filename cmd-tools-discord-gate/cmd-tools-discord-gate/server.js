import express from 'express';
import cookieSession from 'cookie-session';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const {
  PORT = 3000,
  SESSION_SECRET,
  DISCORD_CLIENT_ID,
  DISCORD_CLIENT_SECRET,
  DISCORD_REDIRECT_URI,
  DISCORD_GUILD_ID,
  DISCORD_BOT_TOKEN,
  DISCORD_INVITE_URL = 'https://discord.gg/vekCeHyJuR',
  NODE_ENV = 'development'
} = process.env;

for (const [k,v] of Object.entries({SESSION_SECRET,DISCORD_CLIENT_ID,DISCORD_CLIENT_SECRET,DISCORD_REDIRECT_URI,DISCORD_GUILD_ID,DISCORD_BOT_TOKEN})) {
  if (!v) throw new Error(`Falta configurar ${k} en el entorno.`);
}

app.set('trust proxy', 1);
app.use(cookieSession({
  name: 'cmdtools.sid',
  keys: [SESSION_SECRET],
  httpOnly: true,
  sameSite: 'lax',
  secure: NODE_ENV === 'production',
  // Expire the signed identity session after 24 hours.
  maxAge: 24 * 60 * 60 * 1000
}));

const api = 'https://discord.com/api/v10';
const oauthTokenUrl = 'https://discord.com/api/oauth2/token';
let discordCooldownUntil = 0;

const waitPage = seconds => `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Acceso temporalmente limitado</title><body style="font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px;color:#222"><h2>Discord está limitando temporalmente los accesos</h2><p>No es un problema de tu cuenta. Para proteger el inicio de sesión, espera ${seconds ? `aproximadamente ${seconds} segundos` : 'un poco'} antes de volver a intentarlo.</p><p><a href="/">Volver a CMD Tools</a></p></body></html>`;
const VIP_USER_IDS = new Set([
  '1271819442547855545',
  '766031189965275149',
  '1332825404905361419'
]);
const VIP_SESSION_MS = 10 * 365 * 24 * 60 * 60 * 1000;
const NORMAL_SESSION_MS = 24 * 60 * 60 * 1000;
const hasSession = req => req.session?.discord?.member === true;

async function getGuildMember(userId) {
  const response = await fetch(`${api}/guilds/${DISCORD_GUILD_ID}/members/${userId}`, {
    headers: {Authorization:`Bot ${DISCORD_BOT_TOKEN}`}
  });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`No se pudo verificar la pertenencia (HTTP ${response.status}).`);
  return response.json();
}

async function isGuildAdministrator(member) {
  if (!member?.roles?.length) return false;
  const response = await fetch(`${api}/guilds/${DISCORD_GUILD_ID}/roles`, {
    headers: {Authorization:`Bot ${DISCORD_BOT_TOKEN}`}
  });
  if (!response.ok) throw new Error(`No se pudieron comprobar los roles (HTTP ${response.status}).`);
  const roles = await response.json();
  const adminRoleIds = new Set(roles.filter(role => (BigInt(role.permissions) & 8n) === 8n).map(role => role.id));
  return member.roles.some(roleId => adminRoleIds.has(roleId));
}

async function refreshMembership(req) {
  const userId = req.session?.discord?.id;
  if (!userId) return false;
  const member = await getGuildMember(userId);
  if (!member) {
    req.session = null;
    return false;
  }
  // La pertenencia se consulta en Discord en cada petición protegida.
  // El estado de administrador se determinó durante el OAuth; aquí solo
  // necesitamos comprobar que sigue dentro del servidor.
  const administrator = req.session.discord.administrator === true;
  const vip = VIP_USER_IDS.has(userId) || administrator;
  req.session.discord = {
    ...req.session.discord,
    member: true,
    vip,
    administrator
  };
  req.sessionOptions.maxAge = vip ? VIP_SESSION_MS : NORMAL_SESSION_MS;
  return true;
}

app.get('/auth/discord', (req,res) => {
  const remaining = Math.ceil((discordCooldownUntil - Date.now()) / 1000);
  if (remaining > 0) {
    res.set('Retry-After', String(remaining));
    return res.status(503).send(waitPage(remaining));
  }
  if (req.session.lastAuthStart && Date.now() - req.session.lastAuthStart < 5000) {
    return res.status(429).send(waitPage(5));
  }
  req.session.lastAuthStart = Date.now();
  const state = crypto.randomBytes(24).toString('hex');
  req.session.oauthState = state;
  const u = new URL('https://discord.com/oauth2/authorize');
  u.search = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    response_type: 'code',
    redirect_uri: DISCORD_REDIRECT_URI,
    scope: 'identify guilds.join',
    state
  }).toString();
  res.redirect(u.toString());
});

app.get('/auth/discord/callback', async (req,res) => {
  try {
    if (!req.query.code || !req.query.state || req.query.state !== req.session.oauthState) return res.status(400).send('Solicitud OAuth no válida. Vuelve a intentarlo.');
    delete req.session.oauthState;
    const tokenRes = await fetch(oauthTokenUrl, {
      method: 'POST',
      headers: {'Content-Type':'application/x-www-form-urlencoded', 'Accept':'application/json'},
      body: new URLSearchParams({client_id:DISCORD_CLIENT_ID,client_secret:DISCORD_CLIENT_SECRET,grant_type:'authorization_code',code:String(req.query.code),redirect_uri:DISCORD_REDIRECT_URI})
    });
    const tokenBody = await tokenRes.text();
    let token = {};
    try { token = tokenBody ? JSON.parse(tokenBody) : {}; } catch { /* Discord/edge may return an empty or non-JSON body. */ }
    if (!tokenRes.ok || !token.access_token) {
      const retryHeader = tokenRes.headers.get('retry-after');
      const retrySeconds = retryHeader && Number.isFinite(Number(retryHeader)) ? Math.max(1, Math.ceil(Number(retryHeader))) : null;
      const bodyRetry = Number(token.retry_after);
      const waitSeconds = retrySeconds || (Number.isFinite(bodyRetry) && bodyRetry > 0 ? Math.ceil(bodyRetry) : null);
      // Log diagnostic headers only; never log OAuth codes, secrets, tokens, or response bodies.
      console.error('Discord token exchange failed:', {
        status: tokenRes.status,
        error: token.error || null,
        error_description: token.error_description || null,
        retry_after: waitSeconds,
        content_type: tokenRes.headers.get('content-type'),
        rate_limit_remaining: tokenRes.headers.get('x-ratelimit-remaining'),
        rate_limit_reset_after: tokenRes.headers.get('x-ratelimit-reset-after'),
        cf_ray: tokenRes.headers.get('cf-ray')
      });
      if (tokenRes.status === 429) {
        if (waitSeconds) discordCooldownUntil = Math.max(discordCooldownUntil, Date.now() + waitSeconds * 1000);
        const seconds = waitSeconds || 0;
        res.set('Cache-Control', 'no-store');
        if (seconds) res.set('Retry-After', String(seconds));
        return res.status(503).send(waitPage(seconds));
      }
      throw new Error('Discord no autorizó la sesión.');
    }
    const headers = {Authorization:`Bearer ${token.access_token}`};
    const userRes = await fetch(`${api}/users/@me`,{headers});
    if (!userRes.ok) throw new Error('No se pudo leer tu cuenta de Discord.');
    const user = await userRes.json();

    // El usuario autoriza explícitamente guilds.join en OAuth. El bot, que ya
    // debe estar dentro del servidor, realiza la incorporación por la API oficial.
    const joinRes = await fetch(`${api}/guilds/${DISCORD_GUILD_ID}/members/${user.id}`, {
      method: 'PUT',
      headers: {Authorization:`Bot ${DISCORD_BOT_TOKEN}`,'Content-Type':'application/json'},
      body: JSON.stringify({access_token: token.access_token})
    });
    if (![201,204].includes(joinRes.status)) {
      const details = await joinRes.text();
      console.error('Discord add-member:', joinRes.status, details);
      throw new Error(joinRes.status === 403
        ? 'El bot no tiene acceso para añadir miembros. Comprueba que está en el servidor y que el token es correcto.'
        : `Discord no pudo añadirte al servidor (HTTP ${joinRes.status}).`);
    }

    // Confirmación final: consultar al servidor usando las credenciales del bot.
    const memberRes = await fetch(`${api}/guilds/${DISCORD_GUILD_ID}/members/${user.id}`, {
      headers: {Authorization:`Bot ${DISCORD_BOT_TOKEN}`}
    });
    if (!memberRes.ok) throw new Error('Discord no confirmó tu incorporación al servidor.');

    const administrator = await isGuildAdministrator(await memberRes.json());
    const vip = VIP_USER_IDS.has(user.id) || administrator;
    req.session.discord = {id:user.id, username:user.global_name || user.username, member:true, vip, administrator};
    req.sessionOptions.maxAge = vip ? VIP_SESSION_MS : NORMAL_SESSION_MS;
    return res.redirect('/');
  } catch (e) {
    console.error('Discord OAuth:', e);
    res.status(502).send('No se pudo verificar con Discord. Comprueba la configuración e inténtalo de nuevo.');
  }
});

app.get('/api/discord/status', async (req,res) => {
  res.set('Cache-Control','no-store');
  try {
    const member = await refreshMembership(req);
    res.json({authenticated:member, member, username:req.session?.discord?.username || null, vip:!!req.session?.discord?.vip});
  } catch (error) {
    console.error('Discord membership check:', error.message);
    res.status(503).json({authenticated:false, member:false, error:'No se pudo verificar Discord temporalmente.'});
  }
});
app.post('/auth/logout', (req,res) => { req.session = null; res.redirect('/'); });

// La portada es pública para mostrar el acceso. Las herramientas y sus recursos
// se entregan únicamente a sesiones verificadas como miembros del servidor.
app.use(async (req,res,next) => {
  const publicPaths = new Set(['/','/index.html','/mascara.png','/cristal.css','/auth/discord','/auth/discord/callback','/auth/logout','/api/discord/status']);
  if (publicPaths.has(req.path)) return next();
  try {
    if (!await refreshMembership(req)) return res.status(403).send('Acceso denegado. Únete al Discord y verifica tu cuenta: <a href="/">Volver</a>');
    next();
  } catch (error) {
    console.error('Discord membership middleware:', error.message);
    res.status(503).send('No se pudo verificar tu pertenencia a Discord. Inténtalo de nuevo más tarde.');
  }
});
app.use(express.static(path.join(__dirname,'public'), {index:'index.html'}));
app.get('*', (req,res) => res.status(404).send('No encontrado'));

app.listen(PORT, () => console.log(`cmd tools escuchando en http://localhost:${PORT}`));
