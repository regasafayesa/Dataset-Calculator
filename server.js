const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
app.use(bodyParser.json());

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const PORT = process.env.PORT || 3000;

// In-memory user store (demo). Structure: { username: { pass: '...', history: [...] } }
const users = {};

function ensureUser(u){
  if(!users[u]) users[u] = { pass: null, history: [] };
}

function authMiddleware(req, res, next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({ error: 'Missing authorization' });
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if(!m) return res.status(401).json({ error: 'Invalid authorization' });
  const token = m[1];
  try{
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload.user;
    ensureUser(req.user);
    next();
  }catch(e){
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Login: accepts any non-empty credentials in this demo
app.post('/api/login', (req, res) => {
  const { user, pass } = req.body || {};
  if(!user || !pass) return res.status(400).json({ error: 'Missing user or pass' });
  ensureUser(user);
  users[user].pass = pass; // demo only — do NOT store plaintext in production
  const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
  return res.json({ token, user });
});

app.post('/api/logout', authMiddleware, (req, res) => {
  // stateless token demo — client can just discard token
  res.json({ ok: true });
});

app.get('/api/history', authMiddleware, (req, res) => {
  const u = req.user;
  res.json(users[u].history || []);
});

app.post('/api/history', authMiddleware, (req, res) => {
  const u = req.user;
  const { e, r } = req.body || {};
  if(!e) return res.status(400).json({ error: 'Missing expression' });
  const item = { e: String(e), r: String(r || ''), t: Date.now() };
  users[u].history.unshift(item);
  if(users[u].history.length > 200) users[u].history.length = 200;
  res.json(item);
});

app.delete('/api/history', authMiddleware, (req, res) => {
  const u = req.user;
  users[u].history = [];
  res.json({ ok: true });
});

// Serve static files (the app)
app.use(express.static(path.join(__dirname)));

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
