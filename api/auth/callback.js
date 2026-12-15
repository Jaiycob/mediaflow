const crypto = require("crypto");

module.exports = async (req, res) => {
  try {
    const cookies = Object.fromEntries(
      (req.headers.cookie || "")
        .split(";")
        .map(item => item.trim().split("="))
        .filter(item => item.length >= 2)
        .map(([key, ...value]) => [key, value.join("=")])
    );

    const savedState = cookies.tiktok_state;
    const receivedState = req.query.state;

    res.setHeader("Set-Cookie",
      "tiktok_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=0"
    );

    if (!savedState || !receivedState ||
        !crypto.timingSafeEqual(
          Buffer.from(savedState),
          Buffer.from(String(receivedState))
        )) {
      return res.status(400).send("Erreur : vérification OAuth invalide.");
    }

    if (req.query.error) {
      return res.status(400).send("Autorisation TikTok refusée.");
    }

    const code = req.query.code;
    if (!code) {
      return res.status(400).send("Code TikTok manquant.");
    }

    const response = await fetch(
      "https://open.tiktokapis.com/v2/oauth/token/",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_key: process.env.TIKTOK_CLIENT_KEY,
          client_secret: process.env.TIKTOK_CLIENT_SECRET,
          code,
          grant_type: "authorization_code",
          redirect_uri: "https://mediaflow-wine.vercel.app/api/auth/callback"
        })
      }
    );

    const data = await response.json();

    if (!response.ok || data.error) {
      console.error("TikTok OAuth error:", data);
      return res.status(400).send("Échec de la connexion TikTok.");
    }

    console.log("TikTok OAuth réussi.");

    return res.status(200).send(
      "<h1>Connexion TikTok réussie !</h1><p>Le code a été échangé côté serveur.</p>"
    );

  } catch (error) {
    console.error(error);
    return res.status(500).send("Erreur interne pendant la connexion TikTok.");
  }
};
