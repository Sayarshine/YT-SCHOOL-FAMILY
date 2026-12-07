const express = require('express');
const http = require('http');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(cors());
app.use(express.json({ limit: '50mb' }));

// ========== IN-MEMORY DB ==========
const DB = {
  users: {},
  posts: [],
  messages: {},
  gradePasswords: {},
  teacherPassword: process.env.TEACHER_PASSWORD || 'YTSCHOOL_TEACHER_2024',
  ownerPassword: process.env.OWNER_PASSWORD || 'YTSCHOOL_OWNER_2024'
};

// Initialize grade passwords
for (let i = 1; i <= 12; i++) DB.gradePasswords[i] = 'YT' + (1000 + i);

const JWT_SECRET = process.env.JWT_SECRET || 'yt-school-secret-2024';

// ========== MIDDLEWARE ==========
function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function isAdmin(user) {
  return user.isOwner === true || user.role === 'teacher';
}

function publicUser(u) {
  return { uid: u.uid, name: u.name, email: u.email, phone: u.phone, role: u.role, bio: u.bio, isOwner: u.isOwner };
}

// ========== AUTH (OTP REMOVED) ==========
app.post('/api/register', async (req, res) => {
  const { name, email, phone, password, role, teacherPass } = req.body;
  const contact = (email || phone || '').toLowerCase();
  
  if (!contact || !name || !password) return res.status(400).json({ error: 'Missing fields' });
  if (password.length < 6) return res.status(400).json({ error: 'Password 6+ chars' });
  if (DB.users[contact]) return res.status(400).json({ error: 'Already registered' });

  // Teacher password check
  if (role === 'teacher') {
    if (teacherPass !== DB.teacherPassword) {
      return res.status(400).json({ error: 'Wrong Teacher Password' });
    }
  }

  const hash = await bcrypt.hash(password, 10);
  const uid = 'u' + Date.now();
  const isFirst = Object.keys(DB.users).length === 0;

  const user = {
    uid, name, email: email || '', phone: phone || '',
    password: hash, role, bio: '', isOwner: isFirst, createdAt: Date.now()
  };
  DB.users[contact] = user;
  
  const token = jwt.sign({ uid, key: contact }, JWT_SECRET);
  res.json({ token, user: publicUser(user) });
});

app.post('/api/login', async (req, res) => {
  const { contact, password } = req.body;
  const key = (contact || '').toLowerCase();
  const user = DB.users[key];
  
  if (!user) return res.status(400).json({ error: 'Not found' });
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(400).json({ error: 'Wrong password' });
  
  const token = jwt.sign({ uid: user.uid, key }, JWT_SECRET);
  res.json({ token, user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json(publicUser(DB.users[req.user.key])));

app.put('/api/me', auth, (req, res) => {
  const u = DB.users[req.user.key];
  if (req.body.name) u.name = req.body.name;
  if (req.body.bio !== undefined) u.bio = req.body.bio;
  res.json(publicUser(u));
});

// ========== POSTS ==========
app.get('/api/posts', auth, (req, res) => {
  res.json(DB.posts.slice().reverse().slice(0, 50));
});

app.post('/api/posts', auth, (req, res) => {
  const u = DB.users[req.user.key];
  const post = {
    id: 'p' + Date.now(),
    uid: u.uid, authorName: u.name, authorRole: u.role, authorIsOwner: u.isOwner,
    text: req.body.text || '',
    image: req.body.image || '',
    likes: [], comments: [], createdAt: Date.now()
  };
  DB.posts.push(post);
  io.emit('new-post', post);
  res.json(post);
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const u = DB.users[req.user.key];
  const p = DB.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  if (p.uid !== u.uid) return res.status(403).json({ error: 'Not yours' });
  DB.posts = DB.posts.filter(x => x.id !== req.params.id);
  io.emit('post-deleted', { id: req.params.id });
  res.json({ success: true });
});

app.post('/api/posts/:id/like', auth, (req, res) => {
  const p = DB.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const uid = DB.users[req.user.key].uid;
  if (p.likes.includes(uid)) p.likes = p.likes.filter(x => x !== uid);
  else p.likes.push(uid);
  io.emit('post-updated', p);
  res.json(p);
});

app.post('/api/posts/:id/comment', auth, (req, res) => {
  const p = DB.posts.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const u = DB.users[req.user.key];
  const c = { id: 'c' + Date.now(), authorName: u.name, text: req.body.text, ts: Date.now() };
  p.comments.push(c);
  io.emit('post-updated', p);
  res.json(c);
});

// ========== GRADE PASSWORDS & ADMIN ==========
app.get('/api/grade-passwords', auth, (req, res) => res.json(DB.gradePasswords));

app.post('/api/grade-passwords', auth, (req, res) => {
  const u = DB.users[req.user.key];
  if (!isAdmin(u)) return res.status(403).json({ error: 'Only owner/teacher' });
  DB.gradePasswords = req.body;
  io.emit('grade-passwords-updated', { at: Date.now() });
  res.json(DB.gradePasswords);
});

app.post('/api/verify-grade', auth, (req, res) => {
  const { grade, password } = req.body;
  if (DB.gradePasswords[grade] === password) res.json({ valid: true });
  else res.status(400).json({ valid: false });
});

// ========== CHAT ==========
app.get('/api/chat/:grade', auth, (req, res) => {
  const g = req.params.grade;
  res.json((DB.messages['grade_' + g] || []).slice(-100));
});

app.post('/api/chat/:grade', auth, (req, res) => {
  const g = req.params.grade;
  const u = DB.users[req.user.key];
  const msg = {
    id: 'm' + Date.now(),
    uid: u.uid, authorName: u.name,
    text: req.body.text || '',
    mediaData: req.body.mediaData || '',
    mediaType: req.body.mediaType || 'text',
    fileName: req.body.fileName || '',
    fileSize: req.body.fileSize || 0,
    createdAt: Date.now()
  };
  if (!DB.messages['grade_' + g]) DB.messages['grade_' + g] = [];
  DB.messages['grade_' + g].push(msg);
  if (DB.messages['grade_' + g].length > 500) DB.messages['grade_' + g] = DB.messages['grade_' + g].slice(-500);
  io.to('grade_' + g).emit('new-message', { grade: g, msg });
  res.json(msg);
});

app.get('/', (req, res) => res.json({ status: 'YT School Family API ✅', time: new Date() }));

// ========== SOCKET ==========
io.on('connection', (socket) => {
  socket.on('join-grade', (g) => socket.join('grade_' + g));
  socket.on('leave-grade', (g) => socket.leave('grade_' + g));
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`✅ Server on port ${PORT}`));
