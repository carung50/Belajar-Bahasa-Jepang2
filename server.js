/**
 * japanese_flashcard — Auth Server
 * Stack  : Node.js + Express + MongoDB (Mongoose) + JWT
 * Deploy : Railway / Render
 *
 * ENV variables required (put in .env or platform dashboard):
 *   MONGODB_URI  — MongoDB Atlas connection string
 *   JWT_SECRET   — random secret string (min 32 chars)
 *   PORT         — optional, defaults to 3000
 *
 * Endpoints:
 *   POST   /api/register               — create account
 *   POST   /api/login                  — login → returns JWT token
 *   POST   /api/change-password        — change password (requires JWT)
 *   DELETE /api/accounts/:username     — delete account (requires JWT + password)
 *   GET    /api/accounts               — list all usernames (public info only)
 *   GET    /api/me                     — get current user info (requires JWT)
 *   GET    /                           — serve japanese_flashcard.html
 */

require("dotenv").config();
const express  = require("express");
const mongoose = require("mongoose");
const bcrypt   = require("bcryptjs");
const jwt      = require("jsonwebtoken");
const path     = require("path");

const app  = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET  = process.env.JWT_SECRET  || "change-this-secret-in-production";
const MONGODB_URI = process.env.MONGODB_URI || "";

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.json());

// Serve the HTML app at root
app.get("/", (_, res) => res.sendFile(path.join(__dirname, "japanese_flashcard.html")));

// ─── MongoDB Schema ───────────────────────────────────────────────────────────
const accountSchema = new mongoose.Schema({
  username:     { type: String, required: true, unique: true, lowercase: true, trim: true },
  displayName:  { type: String, required: true, trim: true },
  passwordHash: { type: String, required: true },
  createdAt:    { type: Date, default: Date.now },
  lastLogin:    { type: Date, default: null },
});

const Account = mongoose.model("Account", accountSchema);

// ─── JWT Auth Middleware ──────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token  = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Login diperlukan." });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Token tidak valid atau sudah expired." });
  }
}

// ─── Validation helpers ───────────────────────────────────────────────────────
function validateUsername(u) {
  if (!u || u.length < 3 || u.length > 20)  return "Username harus 3–20 karakter.";
  if (!/^[a-z0-9_]+$/.test(u))              return "Username hanya boleh huruf kecil, angka, dan underscore.";
  return null;
}
function validatePassword(p) {
  if (!p || p.length < 6) return "Password minimal 6 karakter.";
  return null;
}

// ─── POST /api/register ───────────────────────────────────────────────────────
app.post("/api/register", async (req, res) => {
  const { username, displayName, password } = req.body;
  const u  = (username || "").toLowerCase().trim();
  const dn = (displayName || "").trim();

  const uErr = validateUsername(u);
  if (uErr) return res.status(400).json({ error: uErr });
  if (!dn || dn.length > 50)
    return res.status(400).json({ error: "Nama tampilan wajib diisi (maks 50 karakter)." });
  const pErr = validatePassword(password);
  if (pErr) return res.status(400).json({ error: pErr });

  try {
    const existing = await Account.findOne({ username: u });
    if (existing) return res.status(409).json({ error: "Username sudah digunakan." });

    const passwordHash = await bcrypt.hash(password, 12);
    const account = await Account.create({ username: u, displayName: dn, passwordHash });

    const token = jwt.sign(
      { username: u, displayName: dn },
      JWT_SECRET,
      { expiresIn: "30d" }
    );

    return res.status(201).json({
      ok: true, token,
      username: u, displayName: dn,
      createdAt: account.createdAt,
    });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── POST /api/login ──────────────────────────────────────────────────────────
app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;
  const u = (username || "").toLowerCase().trim();
  if (!u || !password) return res.status(400).json({ error: "Username dan password wajib diisi." });

  try {
    const account = await Account.findOne({ username: u });
    if (!account) return res.status(401).json({ error: "Akun tidak ditemukan." });

    const match = await bcrypt.compare(password, account.passwordHash);
    if (!match) return res.status(401).json({ error: "Password salah." });

    account.lastLogin = new Date();
    await account.save();

    const token = jwt.sign(
      { username: account.username, displayName: account.displayName },
      JWT_SECRET,
      { expiresIn: "30d" }
    );

    return res.json({
      ok: true, token,
      username: account.username,
      displayName: account.displayName,
      createdAt: account.createdAt,
      lastLogin: account.lastLogin,
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── GET /api/me ─────────────────────────────────────────────────────────────
app.get("/api/me", requireAuth, async (req, res) => {
  try {
    const account = await Account.findOne({ username: req.user.username });
    if (!account) return res.status(404).json({ error: "Akun tidak ditemukan." });
    return res.json({
      username:    account.username,
      displayName: account.displayName,
      createdAt:   account.createdAt,
      lastLogin:   account.lastLogin,
    });
  } catch (err) {
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── POST /api/change-password ────────────────────────────────────────────────
app.post("/api/change-password", requireAuth, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword) return res.status(400).json({ error: "Semua field wajib diisi." });
  const pErr = validatePassword(newPassword);
  if (pErr) return res.status(400).json({ error: pErr });

  try {
    const account = await Account.findOne({ username: req.user.username });
    if (!account) return res.status(404).json({ error: "Akun tidak ditemukan." });

    const match = await bcrypt.compare(oldPassword, account.passwordHash);
    if (!match) return res.status(401).json({ error: "Password lama salah." });

    account.passwordHash = await bcrypt.hash(newPassword, 12);
    await account.save();
    return res.json({ ok: true, message: "Password berhasil diubah." });
  } catch (err) {
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── DELETE /api/accounts/:username ──────────────────────────────────────────
app.delete("/api/accounts/:username", requireAuth, async (req, res) => {
  const u = req.params.username.toLowerCase().trim();
  const { password } = req.body;

  // Can only delete own account
  if (req.user.username !== u)
    return res.status(403).json({ error: "Anda hanya bisa menghapus akun sendiri." });
  if (!password) return res.status(400).json({ error: "Password wajib diisi." });

  try {
    const account = await Account.findOne({ username: u });
    if (!account) return res.status(404).json({ error: "Akun tidak ditemukan." });

    const match = await bcrypt.compare(password, account.passwordHash);
    if (!match) return res.status(401).json({ error: "Password salah." });

    await Account.deleteOne({ username: u });
    return res.json({ ok: true, message: "Akun berhasil dihapus." });
  } catch (err) {
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── GET /api/accounts ───────────────────────────────────────────────────────
app.get("/api/accounts", async (_, res) => {
  try {
    const accounts = await Account.find({}, "username displayName createdAt lastLogin");
    return res.json({ count: accounts.length, accounts });
  } catch (err) {
    return res.status(500).json({ error: "Terjadi kesalahan server." });
  }
});

// ─── Connect MongoDB then start server ───────────────────────────────────────
if (!MONGODB_URI) {
  console.error("\n❌  MONGODB_URI tidak ditemukan!");
  console.error("    Buat file .env dan isi MONGODB_URI=<connection string dari MongoDB Atlas>\n");
  process.exit(1);
}

mongoose.connect(MONGODB_URI)
  .then(() => {
    console.log("✅  Terhubung ke MongoDB Atlas");
    app.listen(PORT, () => {
      console.log(`\n🗾  Japanese Flashcard Server`);
      console.log(`    Running at : http://localhost:${PORT}`);
      console.log(`    Database   : MongoDB Atlas`);
      console.log(`    Press Ctrl+C to stop.\n`);
    });
  })
  .catch(err => {
    console.error("❌  Gagal koneksi ke MongoDB:", err.message);
    process.exit(1);
  });
