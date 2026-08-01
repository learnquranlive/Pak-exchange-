// Pak Exchange - Real Backend (signup/login only, no payments)
const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

const db = new DatabaseSync(path.join(__dirname, 'users.db'));
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_type TEXT NOT NULL,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    country TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);

app.post('/api/register', async (req, res) => {
  const { accountType, firstName, lastName, email, country, password } = req.body;
  if (!firstName || !lastName || !email || !country || !password) {
    return res.status(400).json({ error: 'Saari fields bharna zaroori hai.' });
  }
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'Yeh email pehle se register hai.' });
  }
  const passwordHash = await bcrypt.hash(password, 10);
  const stmt = db.prepare(`INSERT INTO users (account_type, first_name, last_name, email, country, password_hash) VALUES (?, ?, ?, ?, ?, ?)`);
  const info = stmt.run(accountType || 'personal', firstName, lastName, email, country, passwordHash);
  res.json({ success: true, user: { id: Number(info.lastInsertRowid), firstName, lastName, email } });
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email aur password dono chahiye.' });
  }
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) {
    return res.status(401).json({ error: 'Email ya password ghalat hai.' });
  }
  const match = await bcrypt.compare(password, user.password_hash);
  if (!match) {
    return res.status(401).json({ error: 'Email ya password ghalat hai.' });
  }
  res.json({ success: true, user: { id: user.id, firstName: user.first_name, lastName: user.last_name, email: user.email } });
});

app.listen(PORT, () => {
  console.log(`Pak Exchange backend chal raha hai: http://localhost:${PORT}`);
});
