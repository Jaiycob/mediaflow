const crypto = require("crypto");

module.exports = (req, res) => {
  const clientKey = process.env.TIKTOK_CLIENT_KEY;

  if (!clientKey) {
    return res.status(500).send("TIKTOK_CLIENT_KEY manquant dans Vercel.");
  }

  const redirectUri = "https://mediaflow-wine.vercel.app/api/auth/callback";
  const state = crypto.randomBytes(32).toString("hex");

  res.setHeader("Set-Cookie",
    `tiktok_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=300`
  );

  const params = new URLSearchParams({
    client_key: clientKey,
    response_type: "code",
    scope: "user.info.basic,video.upload,video.publish",
    redirect_uri: redirectUri,
    state: state
  });

  res.writeHead(302, {
    Location: `https://www.tiktok.com/v2/auth/authorize/?${params.toString()}`
  });

  res.end();
};
