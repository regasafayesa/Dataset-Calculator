const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { Pool } = require('pg');
const bcrypt = require('bcrypt');

const app = express();
app.use(bodyParser.json());

const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const PORT = process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'data.sqlite');

// Postgres pool if DATABASE_URL provided
let pgPool = null;
const DATABASE_URL = process.env.DATABASE_URL || null;
if(DATABASE_URL){
  pgPool = new Pool({ connectionString: DATABASE_URL });
}

// Init sqlite DB (fallback)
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

// If using Postgres, ensure tables exist
async function initPostgres(){
  if(!pgPool) return;
  await pgPool.query(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    passhash TEXT NOT NULL
  )`);
  await pgPool.query(`CREATE TABLE IF NOT EXISTS history (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expr TEXT NOT NULL,
    res TEXT,
    created BIGINT NOT NULL DEFAULT (extract(epoch from now()))
  )`);
}
initPostgres().catch(err=>{
  console.error('Postgres init failed', err.message || err);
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
  bcrypt.hash(pass, saltRounds).then(async hash => {
    try{
      if(pgPool){
        await pgPool.query('INSERT INTO users(username, passhash) VALUES($1,$2)', [user, hash]);
      }else{
        const stmt = db.prepare('INSERT INTO users(username, passhash) VALUES(?,?)');
        await new Promise((resV, rej)=> stmt.run(user, hash, function(err){ if(err) rej(err); else resV(this); }));
      }
      const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
      res.json({ token, user });
    }catch(e){
      return res.status(400).json({ error: 'User exists or DB error' });
    }
  }).catch(()=>res.status(500).json({ error: 'Hash error' }));
});

// Login
app.post('/api/login', (req, res) => {
  const { user, pass } = req.body || {};
  if(!user || !pass) return res.status(400).json({ error: 'Missing user or pass' });
  if(pgPool){
    pgPool.query('SELECT id, passhash FROM users WHERE username = $1', [user]).then(result => {
      const row = result.rows[0];
      if(!row) return res.status(401).json({ error: 'Invalid credentials' });
      bcrypt.compare(pass, row.passhash).then(ok => {
        if(!ok) return res.status(401).json({ error: 'Invalid credentials' });
        const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
        res.json({ token, user });
      }).catch(()=>res.status(500).json({ error: 'Compare error' }));
    }).catch(()=>res.status(500).json({ error: 'DB error' }));
  }else{
    db.get('SELECT id, passhash FROM users WHERE username = ?', [user], (err, row) => {
      if(err) return res.status(500).json({ error: 'DB error' });
      if(!row) return res.status(401).json({ error: 'Invalid credentials' });
      bcrypt.compare(pass, row.passhash).then(ok => {
        if(!ok) return res.status(401).json({ error: 'Invalid credentials' });
        const token = jwt.sign({ user }, JWT_SECRET, { expiresIn: '7d' });
        res.json({ token, user });
      }).catch(()=>res.status(500).json({ error: 'Compare error' }));
    });
  }
});

app.post('/api/logout', authMiddleware, (req, res) => {
  res.json({ ok: true });
});

// History endpoints
app.get('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  if(pgPool){
    pgPool.query('SELECT id FROM users WHERE username = $1', [user]).then(r=>{
      const row = r.rows[0]; if(!row) return res.json([]);
      return pgPool.query('SELECT expr as e, res as r, created as t FROM history WHERE user_id = $1 ORDER BY created DESC LIMIT 200', [row.id]);
    }).then(r2=>{
      if(!r2) return res.json([]);
      res.json(r2.rows || []);
    }).catch(()=>res.status(500).json({ error: 'DB error' }));
  }else{
    db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
      if(err || !row) return res.json([]);
      db.all('SELECT expr as e, res as r, created as t FROM history WHERE user_id = ? ORDER BY created DESC LIMIT 200', [row.id], (err2, rows) => {
        if(err2) return res.status(500).json({ error: 'DB error' });
        res.json(rows || []);
      });
    });
  }
});

app.post('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  const { e, r } = req.body || {};
  if(!e) return res.status(400).json({ error: 'Missing expression' });
  if(pgPool){
    pgPool.query('SELECT id FROM users WHERE username = $1', [user]).then(r0=>{
      const row = r0.rows[0]; if(!row) return res.status(400).json({ error: 'User not found' });
      return pgPool.query('INSERT INTO history(user_id, expr, res, created) VALUES($1,$2,$3,extract(epoch from now())) RETURNING id', [row.id, e, r || '']);
    }).then(r2=>{
      res.json({ id: r2.rows[0].id, e, r });
    }).catch(()=>res.status(500).json({ error: 'DB error' }));
  }else{
    db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
      if(err || !row) return res.status(400).json({ error: 'User not found' });
      const stmt = db.prepare('INSERT INTO history(user_id, expr, res, created) VALUES(?,?,?,strftime("%s","now"))');
      stmt.run(row.id, e, r || '', function(err2){
        if(err2) return res.status(500).json({ error: 'DB error' });
        res.json({ id: this.lastID, e, r });
      });
    });
  }
});

app.delete('/api/history', authMiddleware, (req, res) => {
  const user = req.user;
  if(pgPool){
    pgPool.query('DELETE FROM history WHERE user_id = (SELECT id FROM users WHERE username = $1)', [user]).then(()=>res.json({ ok: true })).catch(()=>res.status(500).json({ error: 'DB error' }));
  }else{
    db.get('SELECT id FROM users WHERE username = ?', [user], (err, row) => {
      if(err || !row) return res.status(400).json({ error: 'User not found' });
      db.run('DELETE FROM history WHERE user_id = ?', [row.id], function(err2){
        if(err2) return res.status(500).json({ error: 'DB error' });
        res.json({ ok: true });
      });
    });
  }
});

// Serve static files
app.use(express.static(path.join(__dirname)));

if(require.main === module){
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

module.exports = app;
