const express = require('express');
const http = require('http');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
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
  otps: {},
  teacherPassword: process.env.TEACHER_PASSWORD || 'YTSCHOOL_TEACHER_2024',
  ownerPassword: process.env.OWNER_PASSWORD || 'YTSCHOOL_OWNER_2024'
};

// Initialize grade passwords
for (let i = 1; i <= 12; i++) DB.gradePasswords[i] = 'YT' + (1000 + i);

const JWT_SECRET = process.env.JWT_SECRET || 'yt-school-secret-2024';

// ========== MAIL SETUP ==========
const mailer = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER || '',
    pass: process.env.EMAIL_PASS || ''
  }
});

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

// ========== AUTH ==========
app.post('/api/send-otp', async (req, res) => {
  const { type, contact, name, password, role, teacherPass, action } = req.body;
  
  if (action === 'signup') {
    const key = contact.toLowerCase();
    if (DB.users[key]) return res.status(400).json({ error: 'Already registered' });
    if (password && password.length < 6) return res.status(400).json({ error: 'Password too short' });
    
    // Teacher password check
    if (role === 'teacher') {
      if (teacherPass !== DB.teacherPassword) {
        return res.status(400).json({ error: 'Wrong Teacher Password' });
      }
    }
  } else {
    const user = DB.users[contact.toLowerCase()];
    if (!user) return res.status(400).json({ error: 'Not found' });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: 'Wrong password' });
  }

  const code = Math.floor(100000 + Math.random() * 900000).toString();
  DB.otps[contact] = { code, expires: Date.now() + 5 * 60 * 1000, data: { name, password, role, action, type } };

  try {
    if (type === 'email' && process.env.EMAIL_USER) {
      await mailer.sendMail({
        from: `"YT School Family" <${process.env.EMAIL_USER}>`,
        to: contact,
        subject: 'Your YT School Family OTP Code',
        html: `<div style="font-family:Arial;padding:20px;background:#f5f5f5;">
          <div style="max-width:400px;margin:auto;background:#fff;padding:30px;border-radius:10px;">
            <h2 style="color:#1877F2;">YT SCHOOL FAMILY</h2>
            <p>Your verification code:</p>
            <h1 style="color:#333;font-size:42px;letter-spacing:8px;background:#f0f0f0;padding:20px;border-radius:8px;text-align:center;">${code}</h1>
            <p style="color:#888;font-size:12px;">Expires in 5 minutes.</p>
          </div>
        </div>`
      });
    }
    res.json({ success: true, demoCode: !process.env.EMAIL_USER ? code : undefined });
  } catch (e) {
    res.status(500).json({ error: 'Failed to send: ' + e.message });
  }
});

app.post('/api/verify-otp', async (req, res) => {
  const { contact, code } = req.body;
  const rec = DB.otps[contact];
  if (!rec || rec.code !== code || Date.now() > rec.expires)
    return res.status(400).json({ error: 'Invalid or expired code' });

  const { name, password, role, action, type } = rec.data;
  delete DB.otps[contact];

  if (action === 'signup') {
    const hash = await bcrypt.hash(password, 10);
    const uid = 'u' + Date.now();
    const isFirst = Object.keys(DB.users).length === 0;
    const user = {
      uid, name, email: type === 'email' ? contact : '',
      phone: type === 'phone' ? contact : '',
      password: hash, role, bio: '', isOwner: isFirst, createdAt: Date.now()
    };
    DB.users[contact.toLowerCase()] = user;
    const token = jwt.sign({ uid, key: contact.toLowerCase() }, JWT_SECRET);
    return res.json({ token, user: publicUser(user) });
  } else {
    const user = DB.users[contact.toLowerCase()];
    const token = jwt.sign({ uid: user.uid, key: contact.toLowerCase() }, JWT_SECRET);
    res.json({ token, user: publicUser(user) });
  }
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
    image: req.body.image || '', // base64 image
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

// Owner only: change teacher password
app.post('/api/admin/teacher-password', auth, (req, res) => {
  const u = DB.users[req.user.key];
  if (!u.isOwner) return res.status(403).json({ error: 'Owner only' });
  if (req.body.ownerPassword !== DB.ownerPassword) return res.status(400).json({ error: 'Wrong owner password' });
  DB.teacherPassword = req.body.newTeacherPassword;
  res.json({ success: true });
});

// ========== CHAT (Base64 media — no file storage needed) ==========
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
    mediaData: req.body.mediaData || '', // base64
    mediaType: req.body.mediaType || 'text',
    fileName: req.body.fileName || '',
    fileSize: req.body.fileSize || 0,
    createdAt: Date.now()
  };
  if (!DB.messages['grade_' + g]) DB.messages['grade_' + g] = [];
  DB.messages['grade_' + g].push(msg);
  // Limit 500 messages per grade to avoid memory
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
