import express from 'express';
import session from 'express-session';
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
app.use(session({
  name: 'cmdtools.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production', maxAge: 8 *  60 * 60 * 1000 }
}));

const api = 'https://discord.com/api/v10';
const isMember = req => req.session?.discord?.member === true;

app.get('/auth/discord', (req,res) => {
  const state = crypto.randomBytes(24).toString('hex');
  req.session.oauthState = state;
  const u = new URL('https://discord.com/oauth2/authorize');
  u.search = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    response_type: 'code',
    redirect_uri: DISCORD_REDIRECT_URI,
    scope: 'identify guilds.join',
    state,
    prompt: 'none'
  }).toString();
  res.redirect(u.toString());
});

app.get('/auth/discord/callback', async (req,res) => {
  try {
    if (!req.query.code || !req.query.state || req.query.state !== req.session.oauthState) return res.status(400).send('Solicitud OAuth no válida. Vuelve a intentarlo.');
    delete req.session.oauthState;
    const tokenRes = await fetch(`${api}/oauth2/token`, {
      method: 'POST',
      headers: {'Content-Type':'application/x-www-form-urlencoded'},
      body: new URLSearchParams({client_id:DISCORD_CLIENT_ID,client_secret:DISCORD_CLIENT_SECRET,grant_type:'authorization_code',code:String(req.query.code),redirect_uri:DISCORD_REDIRECT_URI})
    });
    const token = await tokenRes.json();
    if (!tokenRes.ok || !token.access_token) throw new Error('Discord no autorizó la sesión.');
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
        : `Discord no pudo
