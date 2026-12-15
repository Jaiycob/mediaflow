const crypto = require("crypto");

const OWNER = "Jaiycob";
const REPO = "tiktok-private";
const BRANCH = "main";
const FILE = "tokens.json.enc";

function encryptTokens(data, password) {
  const salt = crypto.randomBytes(8);

  // Compatible avec openssl enc -aes-256-cbc -pbkdf2
  const keyIv = crypto.pbkdf2Sync(password, salt, 10000, 48, "sha256");
  const key = keyIv.subarray(0, 32);
  const iv = keyIv.subarray(32, 48);

  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(data, null, 2), "utf8"),
    cipher.final()
  ]);

  return Buffer.concat([
    Buffer.from("Salted__"),
    salt,
    encrypted
  ]);
}

module.exports = async (req, res) => {
  try {
    const cookies = Object.fromEntries(
      (req.headers.cookie || "")
        .split(";")
        .map(item => item.trim())
        .filter(Boolean)
        .map(item => {
          const index = item.indexOf("=");
          return [item.slice(0, index), item.slice(index + 1)];
        })
    );

    const savedState = cookies.tiktok_state;
    const receivedState = String(req.query.state || "");

    res.setHeader("Set-Cookie",
      "tiktok_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=0"
    );

    const a = Buffer.from(savedState || "");
    const b = Buffer.from(receivedState);

    if (!a.length || a.length !== b.length ||
        !crypto.timingSafeEqual(a, b)) {
      return res.status(400).send("Erreur : vérification OAuth invalide.");
    }

    if (req.query.error) {
      return res.status(400).send("Autorisation TikTok refusée.");
    }

    const code = req.query.code;
    if (!code) {
      return res.status(400).send("Code TikTok manquant.");
    }

    const {
      TIKTOK_CLIENT_KEY,
      TIKTOK_CLIENT_SECRET,
      TOKENS_KEY,
      GITHUB_TOKEN
    } = process.env;

    if (!TIKTOK_CLIENT_KEY || !TIKTOK_CLIENT_SECRET ||
        !TOKENS_KEY || !GITHUB_TOKEN) {
      return res.status(500).send("Configuration serveur incomplète.");
    }

    // Échange du code OAuth contre les jetons TikTok
    const tokenResponse = await fetch(
      "https://open.tiktokapis.com/v2/oauth/token/",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_key: TIKTOK_CLIENT_KEY,
          client_secret: TIKTOK_CLIENT_SECRET,
          code,
          grant_type: "authorization_code",
          redirect_uri: "https://mediaflow-wine.vercel.app/api/auth/callback"
        })
      }
    );

    const tokens = await tokenResponse.json();

    if (!tokenResponse.ok || tokens.error ||
        !tokens.access_token || !tokens.refresh_token) {
      console.error("Échec échange OAuth TikTok.");
      return res.status(400).send("Échec de la connexion TikTok.");
    }

    // Chiffrement compatible avec le daily.yml
    const encrypted = encryptTokens(tokens, TOKENS_KEY);

    // Récupérer le SHA du fichier existant dans GitHub
    const githubUrl =
      `https://api.github.com/repos/${OWNER}/${REPO}/contents/${FILE}`;

    const headers = {
      Authorization: `Bearer ${GITHUB_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28"
    };

    const currentResponse = await fetch(
      `${githubUrl}?ref=${BRANCH}`,
      { headers }
    );

    if (!currentResponse.ok) {
      console.error("Lecture du fichier GitHub impossible:",
        currentResponse.status);
      return res.status(502).send("Impossible de lire le dépôt privé.");
    }

    const currentFile = await currentResponse.json();

    // Remplacer le fichier chiffré dans le dépôt privé
    const updateResponse = await fetch(githubUrl, {
      method: "PUT",
      headers: {
        ...headers,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: "Mise à jour sécurisée des jetons TikTok",
        content: encrypted.toString("base64"),
        sha: currentFile.sha,
        branch: BRANCH
      })
    });

    if (!updateResponse.ok) {
      console.error("Échec sauvegarde GitHub:",
        updateResponse.status);
      return res.status(502).send(
        "Connexion TikTok réussie, mais sauvegarde des jetons impossible."
      );
    }

    console.log("Jetons TikTok chiffrés et sauvegardés dans le dépôt privé.");

    return res.status(200).send(
      "<h1>Connexion TikTok réussie !</h1>" +
      "<p>Les jetons ont été chiffrés et sauvegardés dans le dépôt privé.</p>"
    );

  } catch (error) {
    console.error("Erreur callback:", error.message);
    return res.status(500).send("Erreur interne pendant la connexion TikTok.");
  }
};
