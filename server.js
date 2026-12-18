import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import multer from 'multer';
import webPush from 'web-push';

const app = express();
const port = Number(process.env.PORT || 4173);
const root = process.cwd();
const dataDir = path.join(root, 'data');
const uploadDir = path.join(root, 'uploads');
const dbPath = path.join(dataDir, 'database.json');

fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });

const defaultDb = {
  users: [],
  submissions: [],
  submissionsByHash: {},
  notifications: [],
  pushSubscriptions: []
};

function readDb() {
  if (!fs.existsSync(dbPath)) return structuredClone(defaultDb);
  try {
    return JSON.parse(fs.readFileSync(dbPath, 'utf8'));
  } catch {
    return structuredClone(defaultDb);
  }
}

function writeDb(db) {
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
}

let db = readDb();
const sessions = new Map();

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`;
}

function verifyPassword(password, stored) {
  const [salt, digest] = stored.split(':');
  return crypto.timingSafeEqual(
    Buffer.from(digest, 'hex'),
    crypto.scryptSync(password, salt, 64)
  );
}

function updateXpStreak(user) {
  const now = new Date();
  const today = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;
  if (user.lastXpDate === today) return;

  if (user.lastXpDate) {
    const previous = new Date(`${user.lastXpDate}T12:00:00`);
    const current = new Date(`${today}T12:00:00`);
    const gap = Math.round((current - previous) / 86400000);
    if (gap === 1) {
      user.streak = (user.streak || 0) + 1;
      if (user.streak >= 15 && (user.streakShield || 0) === 0) {
        user.streakShield = 1;
      }
    }
    else if (gap === 2 && (user.streakShield || 0) > 0) {
      user.streakShield -= 1;
      user.xpProtected = true;
      user.streak = (user.streak || 0) + 1;
    } else {
      user.streak = 1;
      user.xpProtected = false;
    }
  } else {
    user.streak = 1;
  }

  user.lastXpDate = today;
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    schoolName: user.schoolName,
    className: user.className,
    role: user.role,
    xp: user.xp,
    streak: user.streak,
    badges: user.badges,
    verificationsDone: user.verificationsDone,
    streak: user.streak,
    lastXpDate: user.lastXpDate,
    streakShield: user.streakShield,
    totalSubmissions: user.totalSubmissions
  };
}

function auth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer /, '');
  const userId = token && sessions.get(token);
  const user = db.users.find(item => item.id === userId);
  if (!user) return res.status(401).json({ error: 'Нэвтрэх шаардлагатай' });
  req.user = user;
  next();
}

function admin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Админ эрх шаардлагатай' });
  next();
}

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter(req, file, cb) {
    cb(null, /^image\//.test(file.mimetype));
  }
});

app.use(express.json({ limit: '2mb' }));
app.use('/uploads', express.static(uploadDir));

app.post('/api/auth/register', (req, res) => {
  const { name, schoolName, className, password } = req.body;
  if (!name?.trim() || !schoolName?.trim() || !className?.trim() || !password) {
    return res.status(400).json({ error: 'Сургуулийн бүх мэдээллийг бөглөнө үү' });
  }
  if (db.users.some(user => user.name === name.trim() && user.schoolName === schoolName.trim())) {
    return res.status(409).json({ error: 'Энэ хэрэглэгч аль хэдийн бүртгэгдсэн байна' });
  }

  const user = {
    id: crypto.randomUUID(),
    name: name.trim(),
    schoolName: schoolName.trim(),
    className: className.trim(),
    role: 'student',
    passwordHash: hashPassword(password),
    xp: 285,
    streak: 4,
    lastXpDate: null,
    streakShield: 0,
    xpProtected: false,
    badges: [],
    verificationsDone: 1,
    totalSubmissions: 0,
    createdAt: new Date().toISOString()
  };
  db.users.push(user);
  writeDb(db);

  const token = crypto.randomUUID();
  sessions.set(token, user.id);
  res.status(201).json({ token, user: publicUser(user) });
});

app.post('/api/auth/login', (req, res) => {
  const { name, schoolName, password } = req.body;
  const user = db.users.find(item => item.name === name?.trim() && item.schoolName === schoolName?.trim());
  if (!user || !verifyPassword(password || '', user.passwordHash)) {
    return res.status(401).json({ error: 'Нэр, сургууль эсвэл нууц үг буруу байна' });
  }
  const token = crypto.randomUUID();
  sessions.set(token, user.id);
  res.json({ token, user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json(publicUser(req.user)));

app.post('/api/submissions', auth, upload.single('media'), (req, res) => {
  const { category, location, note, binPhotoConfirmed } = req.body;
  if (!req.file) return res.status(400).json({ error: 'Хогийн савны зураг шаардлагатай' });
  if (!/^image\//.test(req.file.mimetype)) {
    return res.status(400).json({ error: 'Зөвхөн зураг оруулах боломжтой' });
  }
  if (binPhotoConfirmed !== 'true' && binPhotoConfirmed !== true) {
    return res.status(400).json({ error: 'Хогийн савны жинхэнэ зураг гэдгийг батална уу' });
  }

  const fileBuffer = fs.readFileSync(req.file.path);
  const mediaHash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
  if (db.submissionsByHash[mediaHash]) {
    fs.unlinkSync(req.file.path);
    return res.status(409).json({ error: 'Ижил зураг/бичлэг аль хэдийн бүртгэгдсэн байна' });
  }

  const xpByCategory = { 'Хуванцар': 10, 'Цаасан хог': 5, 'Шил': 15, 'Сав': 8, 'Энгийн хог': 3 };
  const xp = xpByCategory[category] || 10;
  const mediaName = `${crypto.randomUUID()}${path.extname(req.file.originalname || '')}`;
  fs.renameSync(req.file.path, path.join(uploadDir, mediaName));

  const submission = {
    id: crypto.randomUUID(),
    userId: req.user.id,
    userName: req.user.name,
    className: req.user.className,
    category,
    location,
    note: note || '',
    xp,
    mediaUrl: `/uploads/${mediaName}`,
    mediaHash,
    mediaType: req.file.mimetype,
    status: 'pending',
    verifiers: [],
    createdAt: new Date().toISOString()
  };

  db.submissions.unshift(submission);
  db.submissionsByHash[mediaHash] = submission.id;
  req.user.totalSubmissions = (req.user.totalSubmissions || 0) + 1;
  updateXpStreak(req.user);
  writeDb(db);

  res.status(201).json(submission);
});

app.get('/api/submissions', auth, (req, res) => {
  res.json(db.submissions);
});

app.post('/api/submissions/:id/verify', auth, (req, res) => {
  const submission = db.submissions.find(item => item.id === req.params.id);
  if (!submission) return res.status(404).json({ error: 'Оруулга олдсонгүй' });
  if (submission.userId === req.user.id) {
    return res.status(400).json({ error: 'Өөрийн оруулгыг батлах боломжгүй' });
  }
  if (submission.status === 'rejected') {
    return res.status(409).json({ error: 'Татгалзсан оруулга батлагдахгүй' });
  }
  if (submission.verifiers.includes(req.user.id)) {
    return res.status(409).json({ error: 'Энэ оруулгыг аль хэдийн баталсан байна' });
  }

  submission.verifiers.push(req.user.id);
  req.user.xp += 2;
  updateXpStreak(req.user);
  req.user.verificationsDone = (req.user.verificationsDone || 0) + 1;
  if (submission.verifiers.length >= 3) submission.status = 'verified';
  writeDb(db);
  res.json(submission);
});

app.post('/api/submissions/:id/review', auth, admin, (req, res) => {
  const submission = db.submissions.find(item => item.id === req.params.id);
  if (!submission) return res.status(404).json({ error: 'Оруулга олдсонгүй' });
  const { action } = req.body;
  if (!['approved', 'rejected'].includes(action)) {
    return res.status(400).json({ error: 'approved эсвэл rejected сонгоно уу' });
  }

  if (submission.status === action) {
    return res.status(409).json({ error: 'Энэ оруулга аль хэдийн энэ төлөвтэй байна' });
  }
  submission.status = action;
  if (action === 'approved') {
    const owner = db.users.find(user => user.id === submission.userId);
    if (owner) owner.xp += submission.xp;
  }
  writeDb(db);
  res.json(submission);
});

app.get('/api/leaderboard', auth, (req, res) => {
  const users = [...db.users]
    .filter(user => user.schoolName === req.user.schoolName)
    .sort((a, b) => b.xp - a.xp)
    .slice(0, 5)
    .map(publicUser);
  res.json(users);
});

app.get('/api/admin/submissions', auth, admin, (req, res) => {
  res.json(db.submissions.map(submission => ({
    ...submission,
    mediaUrl: `${req.protocol}://${req.get('host')}${submission.mediaUrl}`
  })));
});

app.get('/api/admin/summary', auth, admin, (req, res) => {
  res.json({
    users: db.users.length,
    submissions: db.submissions.length,
    pending: db.submissions.filter(item => item.status === 'pending').length,
    approved: db.submissions.filter(item => item.status === 'approved').length,
    rejected: db.submissions.filter(item => item.status === 'rejected').length
  });
});

app.post('/api/admin/bootstrap', (req, res) => {
  const secret = req.body.secret;
  if (!process.env.ADMIN_BOOTSTRAP_SECRET || secret !== process.env.ADMIN_BOOTSTRAP_SECRET) {
    return res.status(403).json({ error: 'Админ bootstrap нууц буруу байна' });
  }
  const { name, schoolName, className, password } = req.body;
  if (!name || !schoolName || !className || !password) {
    return res.status(400).json({ error: 'Админ мэдээлэл дутуу байна' });
  }
  let user = db.users.find(item => item.name === name && item.schoolName === schoolName);
  if (!user) {
    user = {
      id: crypto.randomUUID(), name, schoolName, className, role: 'admin',
      passwordHash: hashPassword(password), xp: 0, streak: 0, badges: [],
      verificationsDone: 0, totalSubmissions: 0, createdAt: new Date().toISOString()
    };
    db.users.push(user);
  } else {
    user.role = 'admin';
  }
  writeDb(db);
  const token = crypto.randomUUID();
  sessions.set(token, user.id);
  res.json({ token, user: publicUser(user) });
});

app.get('/api/push/vapid-public-key', (req, res) => {
  res.json({ publicKey: process.env.VAPID_PUBLIC_KEY || '' });
});

app.post('/api/push/subscribe', auth, (req, res) => {
  const subscription = req.body;
  if (!subscription?.endpoint || !subscription?.keys) {
    return res.status(400).json({ error: 'Push subscription буруу байна' });
  }
  const existing = db.pushSubscriptions.find(item => item.endpoint === subscription.endpoint);
  if (!existing) db.pushSubscriptions.push({ ...subscription, userId: req.user.id });
  writeDb(db);
  res.status(201).json({ ok: true });
});

app.post('/api/notifications/test', auth, (req, res) => {
  db.notifications.unshift({
    id: crypto.randomUUID(),
    userId: req.user.id,
    title: 'Eco School',
    body: 'Өнөөдрийн эко даалгавраа биелүүлээрэй!',
    createdAt: new Date().toISOString()
  });
  writeDb(db);
  res.status(201).json({ title: 'Eco School', body: 'Өнөөдрийн эко даалгавраа биелүүлээрэй!' });
});

app.get('/api/health', (req, res) => res.json({ ok: true, users: db.users.length, submissions: db.submissions.length }));

if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
  webPush.setVapidDetails(
    process.env.VAPID_SUBJECT || 'mailto:admin@ecoschool.local',
    process.env.VAPID_PUBLIC_KEY,
    process.env.VAPID_PRIVATE_KEY
  );
}

async function sendDailyPushReminders() {
  if (!process.env.VAPID_PUBLIC_KEY || !process.env.VAPID_PRIVATE_KEY) return;
  const today = new Date().toISOString().slice(0, 10);
  for (const subscription of db.pushSubscriptions) {
    const user = db.users.find(item => item.id === subscription.userId);
    if (!user || user.lastXpDate === today) continue;
    try {
      await webPush.sendNotification(subscription, JSON.stringify({
        title: 'Eco School — Өнөөдрийн EXP',
        body: 'Хог цэвэрлээд зургаа илгээж streak-ээ хадгална уу.',
        url: '/eco_school_app.html'
      }));
      db.notifications.push({ id: crypto.randomUUID(), userId: user.id, title: 'Daily reminder', body: 'EXP reminder sent', createdAt: new Date().toISOString() });
    } catch (error) {
      if (error.statusCode === 404 || error.statusCode === 410) {
        db.pushSubscriptions = db.pushSubscriptions.filter(item => item.endpoint !== subscription.endpoint);
      }
    }
  }
  writeDb(db);
}

setInterval(sendDailyPushReminders, 60 * 60 * 1000);

app.use(express.static(root, { index: 'eco_school_app.html' }));

app.listen(port, () => {
  console.log(`Eco School server: http://localhost:${port}`);
});
