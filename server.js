const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("fs");

const app = express();
app.use(express.json());

const privateKey = fs.readFileSync("private.pem", "utf8");
const publicKey = fs.readFileSync("public.pem", "utf8");

const users = [];

app.post("/register", async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: "email/password required" });

  const exists = users.find(u => u.email === email);
  if (exists) return res.status(409).json({ error: "user exists" });

  const passwordHash = await bcrypt.hash(password, 10);
  users.push({ email, passwordHash });
  res.json({ ok: true });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = users.find(u => u.email === email);
  if (!user) return res.status(401).json({ error: "invalid credentials" });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: "invalid credentials" });

  const token = jwt.sign(
    { sub: email, role: "user" },
    privateKey,
    { algorithm: "RS512", expiresIn: "10m", issuer: "mini-site" }
  );

  res.json({ token });
});

app.get("/protected", (req, res) => {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ error: "missing token" });

  try {
    const decoded = jwt.verify(token, publicKey, {
      algorithms: ["RS512"],
      issuer: "mini-site",
    });
    res.json({ ok: true, decoded });
  } catch (e) {
    res.status(401).json({ error: "invalid token", message: e.message });
  }
});

app.listen(3000, () => console.log("✅ Server http://localhost:3000"));