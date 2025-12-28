const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');

const app = express();
app.use(bodyParser.json());

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data.sqlite');

// Init sqlite DB
const db = new sqlite3.Database(DB_FILE);
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    passhash TEXT NOT NULL
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    expr TEXT NOT NULL,
    res TEXT,
    created INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
});

function authMiddleware(req, res, next){
  const auth = req.headers.authorization;
  if(!auth) return res.status(401).json({ error: 'Missing authorization' });
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if(!m) return res.status(401).json({ error: 'Invalid authorization' });
  const token = m[1];
  try{
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload.user;
    next();
  }catch(e){
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Register
app.post('/api/register', (req, res) => {
  const { user, pass } = req.body || {};
  if(!user || !pass) return res.status(400).json({ error: 'Missing user or pass' });
  const saltRounds = 10;
  bcrypt.hash(pass, saltRounds).then(hash => {
    const stmt = db.prepare('INSERT INTO users(username, passhash) VALUES(?,?)');
    stmt.run(user, hash, function(err){
      if(err) return res.status(400).json({ error: 'User exists' });
      const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
      res.json({ token, user });
    });
  }).catch(()=>res.status(500).json({ error: 'Hash error' }));
});

// Login
app.post('/api/login', (req, res) => {
  const { user, pass } = req.body || {};
  if(!user || !pass) return res.status(400).json({ error: 'Missing user or pass' });
  db.get('SELECT id, passhash FROM users WHERE username = ?', [user], (err, row) => {
    if(err) return res.status(500).json({ error: 'DB error' });
    if(!row) return res.status(401).json({ error: 'Invalid credentials' });
    bcrypt.compare(pass, row.passhash).then(ok => {
      if(!ok) return res.status(401).json({ error: 'Invalid credentials' });
      const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
      res.json({ token, user });
    }).catch(()=>res.status(500).json({ error: 'Compare error' }));
  });
});

app.post('/api/logout', authMiddleware, (req, res) => {
  res.json({ ok: true });
});

// History endpoints
app.get('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
    if(err || !row) return res.json([]);
    db.all('SELECT expr as e, res as r, created as t FROM history WHERE user_id = ? ORDER BY created DESC LIMIT 200', [row.id], (err2, rows) => {
      if(err2) return res.status(500).json({ error: 'DB error' });
      res.json(rows || []);
    });
  });
});

app.post('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  const { e, r } = req.body || {};
  if(!e) return res.status(400).json({ error: 'Missing expression' });
  db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
    if(err || !row) return res.status(400).json({ error: 'User not found' });
    const stmt = db.prepare('INSERT INTO history(user_id, expr, res, created) VALUES(?,?,?,strftime("%s","now"))');
    stmt.run(row.id, e, r || '', function(err2){
      if(err2) return res.status(500).json({ error: 'DB error' });
      res.json({ id: this.lastID, e, r });
    });
  });
});

app.delete('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
    if(err || !row) return res.status(400).json({ error: 'User not found' });
    db.run('DELETE FROM history WHERE user_id = ?', [row.id], function(err2){
      if(err2) return res.status(500).json({ error: 'DB error' });
      res.json({ ok: true });
    });
  });
});

// Serve static files
app.use(express.static(path.join(__dirname)));

if(require.main === module){
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

module.exports = app;
