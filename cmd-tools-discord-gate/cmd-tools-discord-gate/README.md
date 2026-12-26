# cmd tools — acceso y unión automática mediante bot de Discord

La web solicita autorización OAuth al visitante y utiliza el bot para añadir su cuenta al servidor oficial. Solo después de que Discord confirme que ya es miembro se desbloquean Converter y Studio.

## Configuración de Discord

1. En https://discord.com/developers/applications crea una aplicación y añade un bot en la sección **Bot**.
2. Invita ese bot a tu servidor `vekCeHyJuR` (o al servidor que configures). El bot debe permanecer dentro del servidor.
3. Copia el **Application / Client ID**, el **Client Secret** de OAuth2 y el **Bot Token**. El Bot Token es secreto: nunca lo pongas en HTML ni lo compartas.
4. Copia el **Server ID** del servidor (activa Developer Mode en Discord y usa Copy Server ID).
5. En OAuth2 añade como Redirect URL exacta: `https://TU-DOMINIO/auth/discord/callback`.
6. Configura las variables del archivo `.env.example` en tu hosting. Usa un `SESSION_SECRET` aleatorio y HTTPS en producción.

## Variables necesarias

- `SESSION_SECRET`
- `DISCORD_CLIENT_ID`
- `DISCORD_CLIENT_SECRET`
- `DISCORD_REDIRECT_URI`
- `DISCORD_GUILD_ID`
- `DISCORD_BOT_TOKEN`

## Funcionamiento

1. El visitante pulsa «Conectar Discord y entrar».
2. Discord pide al usuario que autorice `identify` y `guilds.join`. Este consentimiento del usuario es obligatorio; un bot no puede meter a alguien en un servidor sin autorización de esa persona.
3. El backend obtiene su identidad y llama al endpoint oficial de Discord para añadirlo al servidor mediante el bot y el token OAuth del propio usuario.
4. El backend confirma la pertenencia consultando el miembro del servidor con el bot.
5. Solo entonces crea la sesión que permite servir `converter.html`, `studio.html` y sus recursos.

Si el usuario ya estaba dentro, la API confirma su pertenencia y también obtiene acceso. Si Discord rechaza la incorporación, la web permanece bloqueada.

## Ejecutar

```bash
npm install
npm start
```

El proyecto requiere un hosting Node.js persistente y HTTPS. No uses un hosting estático: el token del bot y el secreto OAuth deben permanecer exclusivamente en el servidor.
