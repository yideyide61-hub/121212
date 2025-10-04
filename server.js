// server/server.js
require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const nodemailer = require('nodemailer');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

// Serve public static files
app.use(express.static(path.join(__dirname, '..', 'public')));

// Ensure uploads directory exists
const UPLOAD_DIR = path.join(__dirname, '..', 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

// ----------------- MONGOOSE -----------------
mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
}).then(()=> console.log('MongoDB connected'))
  .catch(err => console.error('Mongo error', err));

// User model
const UserSchema = new mongoose.Schema({
  email: { type: String, unique: true },
  passwordHash: String,
  name: String,
  role: { type: String, default: 'customer' } // 'admin' or 'customer'
});
const User = mongoose.model('User', UserSchema);

// Submission model
const SubmissionSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  emailAtSubmission: String,
  title: String,
  description: String,
  otherInfo: Object,
  images: [String], // relative paths or URLs
  createdAt: { type: Date, default: Date.now }
});
const Submission = mongoose.model('Submission', SubmissionSchema);

// ----------------- AUTH HELPERS -----------------
const JWT_SECRET = process.env.JWT_SECRET || 'devsecret';

function createToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

async function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ message: 'Missing Authorization header' });
  const token = header.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Invalid auth header' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

// ----------------- MULTER (file uploads) -----------------
// limit per file 10MB (adjustable), and server-side limit on number of files
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, UPLOAD_DIR);
  },
  filename: function (req, file, cb) {
    const safeName = Date.now() + '-' + Math.random().toString(36).slice(2,10) + '-' + file.originalname.replace(/\s+/g,'_');
    cb(null, safeName);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: (process.env.MAX_FILE_MB ? Number(process.env.MAX_FILE_MB) : 10) * 1024 * 1024 },
  fileFilter: function (req, file, cb) {
    // accept only images
    if (!file.mimetype.startsWith('image/')) {
      return cb(new Error('Only image files are allowed'));
    }
    cb(null, true);
  }
});

// Serve uploaded files statically at /uploads
app.use('/uploads', express.static(UPLOAD_DIR));

// ----------------- EMAIL (nodemailer) -----------------
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: process.env.SMTP_SECURE === 'true', // true for 465
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// ----------------- ROUTES -----------------

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password required' });
    const exists = await User.findOne({ email });
    if (exists) return res.status(400).json({ message: 'User already exists' });
    const hash = await bcrypt.hash(password, 10);
    const user = await User.create({ email, passwordHash: hash, name });
    const token = createToken(user);
    res.json({ token, user: { id: user._id, email: user.email, name: user.name } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(400).json({ message: 'Invalid credentials' });
    const token = createToken(user);
    res.json({ token, user: { id: user._id, email: user.email, name: user.name, role: user.role } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Upload endpoint -- accepts single file per request (client will upload files individually for per-file progress)
// We limit the endpoint to single file at a time; the client will call repeatedly up to 20 files.
app.post('/api/upload-single', authMiddleware, upload.single('image'), async (req, res) => {
  try {
    // Enforce max 20 files per overall submission is handled client-side and later when creating the Submission
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });
    // Return accessible URL
    const fileUrl = `${req.protocol}://${req.get('host')}/uploads/${encodeURIComponent(req.file.filename)}`;
    res.json({ url: fileUrl, filename: req.file.filename });
  } catch (e) {
    console.error('upload error', e);
    res.status(500).json({ message: e.message || 'Upload failed' });
  }
});

// Create submission (metadata + list of image URLs)
app.post('/api/submit', authMiddleware, async (req, res) => {
  try {
    const { title, description, images = [], otherInfo = {} } = req.body;
    if (!title) return res.status(400).json({ message: 'Title required' });
    if (!Array.isArray(images)) return res.status(400).json({ message: 'Images must be array' });
    if (images.length > 20) return res.status(400).json({ message: 'Max 20 images allowed' });
    const userRecord = await User.findById(req.user.id);
    const submission = await Submission.create({
      user: userRecord ? userRecord._id : null,
      emailAtSubmission: userRecord ? userRecord.email : null,
      title,
      description,
      otherInfo,
      images
    });

    // send admin email (non-blocking)
    (async () => {
      try {
        const adminEmail = process.env.ADMIN_EMAIL;
        if (adminEmail) {
          const bodyText = `New submission: ${title}\nFrom: ${userRecord?.email || 'unknown'}\nDescription: ${description}\nImages:\n${images.join('\n')}\n\nOther info (JSON):\n${JSON.stringify(otherInfo, null, 2)}\n`;
          await transporter.sendMail({
            from: process.env.SMTP_FROM || process.env.SMTP_USER,
            to: adminEmail,
            subject: `New submission: ${title}`,
            text: bodyText
          });
        }
      } catch (err) {
        console.error('Failed to email admin', err);
      }
    })();

    res.json({ submissionId: submission._id, submission });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Admin: list submissions (admin-only)
app.get('/api/admin/submissions', authMiddleware, async (req, res) => {
  try {
    const userRecord = await User.findById(req.user.id);
    if (!userRecord || userRecord.role !== 'admin') return res.status(403).json({ message: 'Admin only' });
    const list = await Submission.find().populate('user', 'email name').sort({ createdAt: -1 }).limit(200);
    res.json({ list });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: 'Server error' });
  }
});

// Fallback - serve index
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'upload.html'));
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`Server listening on ${PORT}`));
