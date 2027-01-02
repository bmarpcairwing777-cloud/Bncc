require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
const nodeCrypto = require('crypto');
const { v2: cloudinary } = require('cloudinary');
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const emailjs = require('@emailjs/nodejs');

const app = express();

// Render sits behind a proxy; trust it so req.ip is the real client IP
// (used to bind reset tickets and per-IP rate limits).
app.set('trust proxy', 1);

const allowedOrigins = [
  process.env.FRONTEND_URL,
  'https://bmarpc-bncc-air-wing.netlify.app',
  'http://localhost:5500',
  'http://127.0.0.1:5500',
  'http://localhost:3000'
].filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json());

const BCRYPT_SALT_ROUNDS = 10;
const DEFAULT_PASSWORD = 'password';
const JWT_SECRET = process.env.JWT_SECRET || 'bmarpc-dev-secret-change-in-production';

async function verifyTurnstile(token, remoteip) {
  const secret = process.env.TURNSTILE_SECRET;
  if (!token || !secret) return false;
  try {
    const body = new URLSearchParams({ secret, response: token });
    if (remoteip) body.set('remoteip', remoteip);
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', body, signal: AbortSignal.timeout(10000)
    });
    if (!res.ok) return false;
    const data = await res.json();
    return data && data.success === true;
  } catch (e) { console.error('Turnstile verify error:', e.message); return false; }
}

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SECRET_KEY;

if (!supabaseUrl || !supabaseKey) {
  console.error('FATAL: SUPABASE_URL or SUPABASE_SECRET_KEY is not set');
  process.exit(1);
}

const supabase = createClient(supabaseUrl, supabaseKey);

// Configure Cloudinary
// Supports either the combined CLOUDINARY_URL format
//   cloudinary://<api_key>:<api_secret>@<cloud_name>
// or the three separate env vars CLOUDINARY_CLOUD_NAME / _API_KEY / _API_SECRET
let cloudinaryConfig = {
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
};
if (process.env.CLOUDINARY_URL) {
  const url = new URL(process.env.CLOUDINARY_URL);
  cloudinaryConfig = {
    cloud_name: url.host,
    api_key: url.username,
    api_secret: url.password,
  };
}
cloudinary.config(cloudinaryConfig);
if (!cloudinaryConfig.cloud_name || !cloudinaryConfig.api_key || !cloudinaryConfig.api_secret) {
  console.error('WARNING: Cloudinary is not fully configured (check CLOUDINARY_URL or CLOUDINARY_CLOUD_NAME / _API_KEY / _API_SECRET env vars)');
}

// Email sending via EmailJS (@emailjs/nodejs) — HTTPS only, no SMTP.
// Configure with EMAILJS_PUBLIC_KEY, EMAILJS_PRIVATE_KEY, EMAILJS_SERVICE_ID and
// EMAILJS_TEMPLATE_ID. The email content (subject, body, From) lives in the EmailJS
// template; the values below are passed to it as template variables.
async function sendPasswordResetConfirmationEmail({ to, fullName, cadetNo }) {
  const missing = [
    ['EMAILJS_PUBLIC_KEY', process.env.EMAILJS_PUBLIC_KEY],
    ['EMAILJS_SERVICE_ID', process.env.EMAILJS_SERVICE_ID],
    ['EMAILJS_TEMPLATE_ID', process.env.EMAILJS_TEMPLATE_ID]
  ].filter(([, value]) => !value).map(([name]) => name);
  if (missing.length > 0) {
    throw new Error('EmailJS not configured — missing environment variable(s): ' + missing.join(', '));
  }

  const resetTime = new Date().toLocaleString('en-GB', { timeZone: 'Asia/Dhaka' });

  const options = { publicKey: process.env.EMAILJS_PUBLIC_KEY };
  if (process.env.EMAILJS_PRIVATE_KEY) {
    options.privateKey = process.env.EMAILJS_PRIVATE_KEY;
  }

  let response;
  try {
    response = await emailjs.send(
      process.env.EMAILJS_SERVICE_ID,
      process.env.EMAILJS_TEMPLATE_ID,
      {
        to_email: to,
        cadet_name: fullName,
        cadet_no: cadetNo,
        reset_time: resetTime,
        login_url: 'https://bmarpc-bncc-air-wing.netlify.app/login.html'
      },
      options
    );
  } catch (err) {
    console.error("EmailJS send error status:", err?.status);
    console.error("EmailJS send error text:", err?.text);
    console.error("EmailJS send error object:", JSON.stringify(err, Object.getOwnPropertyNames(err || {})));
    console.error("EMAILJS env present:", {
      service: Boolean(process.env.EMAILJS_SERVICE_ID),
      template: Boolean(process.env.EMAILJS_TEMPLATE_ID),
      publicKey: Boolean(process.env.EMAILJS_PUBLIC_KEY),
      privateKey: Boolean(process.env.EMAILJS_PRIVATE_KEY)
    });
    throw err;
  }

  console.log('EmailJS confirmation sent ->', JSON.stringify({ to, status: response.status, text: response.text }));
  return response;
}

if (process.env.EMAILJS_PUBLIC_KEY && process.env.EMAILJS_PRIVATE_KEY &&
    process.env.EMAILJS_SERVICE_ID && process.env.EMAILJS_TEMPLATE_ID) {
  console.log('EmailJS configured (public key, private key, service ID and template ID present)');
} else {
  console.log('WARNING: EmailJS not fully configured — set EMAILJS_PUBLIC_KEY, EMAILJS_PRIVATE_KEY, EMAILJS_SERVICE_ID, EMAILJS_TEMPLATE_ID');
}

async function sendSelectionEmail({ to, cadetName, classSection, whatsapp }) {
  const missing = [
    ['EMAILJS_PUBLIC_KEY', process.env.EMAILJS_PUBLIC_KEY],
    ['EMAILJS_SERVICE_ID', process.env.EMAILJS_SERVICE_ID],
    ['EMAILJS_SELECTION_TEMPLATE_ID', process.env.EMAILJS_SELECTION_TEMPLATE_ID]
  ].filter(([, value]) => !value).map(([name]) => name);
  if (missing.length > 0) {
    throw new Error('EmailJS not configured — missing environment variable(s): ' + missing.join(', '));
  }

  const sentTime = new Date().toLocaleString('en-GB', { timeZone: 'Asia/Dhaka' });

  const options = { publicKey: process.env.EMAILJS_PUBLIC_KEY };
  if (process.env.EMAILJS_PRIVATE_KEY) {
    options.privateKey = process.env.EMAILJS_PRIVATE_KEY;
  }

  let response;
  try {
    response = await emailjs.send(
      process.env.EMAILJS_SERVICE_ID,
      process.env.EMAILJS_SELECTION_TEMPLATE_ID,
      {
        to_email: to,
        cadet_name: cadetName,
        class_section: classSection,
        whatsapp: whatsapp,
        selection_time: sentTime
      },
      options
    );
  } catch (err) {
    console.error("EmailJS send error status:", err?.status);
    console.error("EmailJS send error text:", err?.text);
    console.error("EmailJS send error object:", JSON.stringify(err, Object.getOwnPropertyNames(err || {})));
    console.error("EMAILJS env present:", {
      service: Boolean(process.env.EMAILJS_SERVICE_ID),
      template: Boolean(process.env.EMAILJS_SELECTION_TEMPLATE_ID),
      publicKey: Boolean(process.env.EMAILJS_PUBLIC_KEY),
      privateKey: Boolean(process.env.EMAILJS_PRIVATE_KEY)
    });
    throw err;
  }

  console.log('EmailJS selection email sent ->', JSON.stringify({ to, status: response.status, text: response.text }));
  return response;
}

if (process.env.EMAILJS_PUBLIC_KEY && process.env.EMAILJS_PRIVATE_KEY &&
    process.env.EMAILJS_SERVICE_ID && process.env.EMAILJS_SELECTION_TEMPLATE_ID) {
  console.log('EmailJS Selection Template configured');
} else {
  console.log('WARNING: EmailJS Selection Template not configured — set EMAILJS_SELECTION_TEMPLATE_ID');
}

// Multer config with CloudinaryStorage
const cloudinaryStorage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: {
    folder: 'bmarpc-cadets',
    allowed_formats: ['jpg', 'jpeg', 'png', 'webp'],
    transformation: [{ width: 800, height: 800, crop: 'limit' }],
  },
});

const upload = multer({
  storage: cloudinaryStorage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only image files are allowed!'), false);
    }
  }
});

// Legacy local upload for backward compatibility (notices)
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const localStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const localUpload = multer({
  storage: localStorage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only image files are allowed!'), false);
    }
  }
});

// Seed default users on first deploy (only if table is empty)
async function seedDefaultUsers() {
  const { count } = await supabase
    .from('cadets')
    .select('*', { count: 'exact', head: true });

  if (count > 0) return;

  const defaultHash = await bcrypt.hash(DEFAULT_PASSWORD, BCRYPT_SALT_ROUNDS);

  const seedUsers = [
    { name: 'John Doe', full_name_bn: 'জন ডো', cadet_no: '001', password_hash: defaultHash, roll_sec: '12A', batch: '02', rank: 'CUO', shift: 'EV', nationality: 'Bangladesh', sex: 'Male', is_admin: false, father_mobile: '01712345678', mother_mobile: '01812345678', mobile_whatsapp: '01912345678', personal_email: 'john@example.com' },
    { name: 'Jane Smith', full_name_bn: 'জেন স্মিথ', cadet_no: '002', password_hash: defaultHash, roll_sec: '11B', batch: '01', rank: 'SGT', shift: 'BV', nationality: 'Bangladesh', sex: 'Female', is_admin: false, father_mobile: '01712345679', mother_mobile: '01812345679', mobile_whatsapp: '01912345679', personal_email: 'jane@example.com' },
    { name: 'Amor Ibne Hossain', full_name_bn: 'আমর ইবনে হোসেন', cadet_no: '25561220', password_hash: defaultHash, roll_sec: '3279 H', batch: '2027', rank: 'Cadet Lance Corporal', shift: 'BV', nationality: 'Bangladesh', sex: 'Male', is_admin: true, father_mobile: '01712345670', mother_mobile: '01812345670', mobile_whatsapp: '01912345670', personal_email: 'amor@example.com' },
  ];

  const { error } = await supabase.from('cadets').insert(seedUsers);
  if (error) console.error('Seed error:', error.message);
  else console.log('Seeded default users');
}

app.get('/', (req, res) => res.send('Server running'));
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// Serve uploaded files (legacy)
app.use('/uploads', express.static(uploadDir));

// ---------- Cloudinary Upload ----------
app.post('/api/upload', upload.single('image'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No image file provided' });
    }
    // CloudinaryStorage puts the result in req.file.path (secure URL)
    res.json({
      message: 'Image uploaded successfully',
      url: req.file.path,
      publicId: req.file.filename,
    });
  } catch (err) {
    console.error('Upload error:', err);
    res.status(500).json({ error: 'Upload failed' });
  }
});

// ---------- Auth / RBAC ----------

// Reads the JWT from the Authorization header, verifies it, and attaches the
// decoded payload to req. Sets req.user = null when the token is absent/invalid.
function attachUser(req, res, next) {
  req.user = null;
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return next();
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
  } catch (e) {
    req.user = null;
  }
  next();
}

// Guards admin-only routes: a valid JWT whose is_admin flag is true.
function verifyAdmin(req, res, next) {
  if (!req.user || !req.user.is_admin) {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

// Attach the decoded JWT (if any) to every request.
app.use(attachUser);

app.post('/login', async (req, res) => {
  const tsToken = req.body['cf-turnstile-response'] || req.body.turnstileToken;
  const tsOk = await verifyTurnstile(tsToken, req.ip);
  if (!tsOk) return res.status(400).json({ error: 'Captcha verification failed. Please refresh and try again.' });

  const { name, cadetNo, password } = req.body;

  if (!name || !cadetNo || !password) {
    return res.status(400).json({ error: 'Name, Cadet No, and Password are required' });
  }

  const { data: rows, error } = await supabase
    .from('cadets')
    .select('*')
    .eq('cadet_no', cadetNo)
    .limit(1);

  if (error) return res.status(500).json({ error: error.message });
  if (!rows || rows.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const cadet = rows[0];
  if (cadet.name.toLowerCase() !== name.toLowerCase()) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const isValid = await bcrypt.compare(password, cadet.password_hash);
  if (!isValid) return res.status(401).json({ error: 'Invalid password' });

  const { password_hash, ...safe } = cadet;

  const token = jwt.sign(
    {
      id: cadet.id,
      cadetNo: cadet.cadet_no,
      name: cadet.name,
      is_admin: Boolean(cadet.is_admin),
    },
    JWT_SECRET,
    { expiresIn: '12h' }
  );

  res.json({
    message: 'Login successful',
    token,
    cadet: {
      ...safe,
      cadetNo: safe.cadet_no,
      rollSec: safe.roll_sec,
      photoUrl: safe.photo_url || '',
      presentAddress: safe.present_address || '',
      permanentAddress: safe.permanent_address || '',
      fathersName: safe.fathers_name || '',
      mothersName: safe.mothers_name || '',
      mobileWhatsapp: safe.mobile_whatsapp || '',
      is_admin: Boolean(cadet.is_admin),
      attendance: safe.attendance || [],
      lastUpdated: safe.last_updated || safe.created_at
    }
  });
});

// ---------- Register ----------

app.post('/register', verifyAdmin, upload.single('photo'), async (req, res) => {
  const { name, cadetNo, password, rollSec, batch, rank, shift, nationality, sex, photoUrl, presentAddress, permanentAddress, fathersName, mothersName, mobileWhatsapp, dateOfBirth, birthRegistrationNumber, bloodGroup, fullNameBn, full_name_bn } = req.body;
  const fullNameBnValue = fullNameBn !== undefined ? fullNameBn : full_name_bn;

  if (!name || !cadetNo || !password) {
    return res.status(400).json({ error: 'Name, Cadet No, and Password are required' });
  }

  const { data: existing } = await supabase
    .from('cadets')
    .select('id')
    .eq('cadet_no', cadetNo)
    .limit(1);

  if (existing && existing.length > 0) {
    return res.status(409).json({ error: 'Cadet No already exists' });
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

  let finalPhotoUrl = '';
  if (req.file) {
    finalPhotoUrl = req.file.path;
  }
  if (photoUrl) {
    finalPhotoUrl = photoUrl;
  }

  const { error } = await supabase.from('cadets').insert({
    name,
    cadet_no: cadetNo,
    password_hash: passwordHash,
    roll_sec: rollSec || '',
    batch: batch || '',
    rank: rank || 'Cadet',
    shift: shift || 'EV',
    nationality: nationality || 'Bangladeshi',
    sex: sex || 'Male',
    photo_url: finalPhotoUrl,
    present_address: presentAddress || '',
    permanent_address: permanentAddress || '',
    fathers_name: fathersName || '',
    mothers_name: mothersName || '',
    mobile_whatsapp: mobileWhatsapp || '',
    date_of_birth: dateOfBirth || null,
    birth_registration_number: birthRegistrationNumber || '',
    blood_group: bloodGroup || '',
    full_name_bn: fullNameBnValue || null,
  });

  if (error) return res.status(500).json({ error: error.message });

  res.status(201).json({ message: 'User registered successfully', cadetNo, photoUrl: finalPhotoUrl });
});

// ---------- Notices ----------

app.get('/notices', async (req, res) => {
  const { data, error } = await supabase
    .from('notices')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });

  const mapped = (data || []).map((n, i) => ({
    _id: i + 1,
    id: n.id,
    title: n.title,
    content: n.content,
    type: n.type || 'info',
    imageUrl: n.image_url || '',
    createdAt: n.created_at,
  }));

  res.json({ notices: mapped });
});

// POST to add a new notice (with optional image - stored on Cloudinary)
app.post('/notices', verifyAdmin, upload.single('image'), async (req, res) => {
  const { title, content, type } = req.body;
  if (!title || !content) {
    return res.status(400).json({ error: 'Title and content are required' });
  }

  let imageUrl = '';
  if (req.file) {
    imageUrl = req.file.path;
  }

  const { data, error } = await supabase
    .from('notices')
    .insert({ title, content, type: type || 'info', image_url: imageUrl })
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });

  res.status(201).json({
    message: 'Notice added successfully',
    notice: {
      _id: 1,
      id: data.id,
      title: data.title,
      content: data.content,
      type: data.type,
      imageUrl: data.image_url || '',
      createdAt: data.created_at,
    },
  });
});

// PUT to update an existing notice (preserves the image unless a new one is uploaded)
app.put('/notices/:id', verifyAdmin, upload.single('image'), async (req, res) => {
  const { title, content, type } = req.body;
  if (!title || !content) {
    return res.status(400).json({ error: 'Title and content are required' });
  }

  let imageUrl;
  if (req.file) {
    imageUrl = req.file.path;
  } else {
    const { data: existing } = await supabase
      .from('notices')
      .select('image_url')
      .eq('id', req.params.id)
      .single();
    imageUrl = existing?.image_url || '';
  }

  const { data, error } = await supabase
    .from('notices')
    .update({ title, content, type: type || 'info', image_url: imageUrl })
    .eq('id', req.params.id)
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Notice not found' });

  res.json({
    message: 'Notice updated successfully',
    notice: {
      id: data.id,
      title: data.title,
      content: data.content,
      type: data.type,
      imageUrl: data.image_url || '',
      createdAt: data.created_at,
    },
  });
});

app.delete('/notices/:id', verifyAdmin, async (req, res) => {
  const { data: deleted, error } = await supabase
    .from('notices')
    .delete()
    .eq('id', req.params.id)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (deleted.length === 0) return res.status(404).json({ error: 'Notice not found' });

  res.json({ message: 'Notice deleted successfully', notice: deleted[0] });
});

// ---------- Students / Cadets ----------

app.get('/students', async (req, res) => {
  const { data, error } = await supabase.from('cadets').select('*');
  if (error) return res.status(500).json({ error: error.message });

  const students = (data || []).map(({ password_hash, ...safe }) => ({
    ...safe,
    cadetNo: safe.cadet_no,
    rollSec: safe.roll_sec,
    photoUrl: safe.photo_url,
    presentAddress: safe.present_address || '',
    permanentAddress: safe.permanent_address || '',
    fathersName: safe.fathers_name || '',
    mothersName: safe.mothers_name || '',
    mobileWhatsapp: safe.mobile_whatsapp || '',
    lastUpdated: safe.last_updated,
  }));

  res.json({ students });
});

app.get('/students/:cadetNo', async (req, res) => {
  const key = req.params.cadetNo;
  const numericId = /^\d+$/.test(key) && key.length < 10 ? Number(key) : null;

  let { data, error } = await supabase
    .from('cadets')
    .select('*')
    .eq('cadet_no', key)
    .limit(1);

  if (!error && (!data || data.length === 0) && numericId !== null) {
    ({ data, error } = await supabase
      .from('cadets')
      .select('*')
      .eq('id', numericId)
      .limit(1));
  }

  if (error) return res.status(500).json({ error: error.message });
  if (!data || data.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const { password_hash, ...safe } = data[0];
  res.json({
    cadet: {
      ...safe,
      cadetNo: safe.cadet_no,
      rollSec: safe.roll_sec,
      photoUrl: safe.photo_url,
      presentAddress: safe.present_address || '',
      permanentAddress: safe.permanent_address || '',
      fathersName: safe.fathers_name || '',
      mothersName: safe.mothers_name || '',
      mobileWhatsapp: safe.mobile_whatsapp || '',
      lastUpdated: safe.last_updated,
      fullNameBn: safe.full_name_bn || '',
    },
  });
});

app.put('/students/:cadetNo', verifyAdmin, upload.single('photo'), async (req, res) => {
  const { name, rollSec, batch, rank, shift, nationality, sex, photoUrl, password, presentAddress, permanentAddress, fathersName, mothersName, mobileWhatsapp, personalEmail, dateOfBirth, birthRegistrationNumber, bloodGroup } = req.body;
  const fullNameBn = req.body.fullNameBn !== undefined ? req.body.fullNameBn : req.body.full_name_bn;

  const updatePayload = {};
  if (name) updatePayload.name = name;
  if (rollSec) updatePayload.roll_sec = rollSec;
  if (batch) updatePayload.batch = batch;
  if (rank) updatePayload.rank = rank;
  if (shift) updatePayload.shift = shift;
  if (nationality) updatePayload.nationality = nationality;
  if (sex) updatePayload.sex = sex;
  if (req.file) updatePayload.photo_url = req.file.path;
  if (photoUrl) updatePayload.photo_url = photoUrl;
  if (presentAddress) updatePayload.present_address = presentAddress;
  if (permanentAddress) updatePayload.permanent_address = permanentAddress;
  if (fathersName) updatePayload.fathers_name = fathersName;
  if (mothersName) updatePayload.mothers_name = mothersName;
  if (mobileWhatsapp) updatePayload.mobile_whatsapp = mobileWhatsapp;
  if (personalEmail) updatePayload.personal_email = personalEmail;
  if (dateOfBirth) updatePayload.date_of_birth = dateOfBirth;
  if (birthRegistrationNumber) updatePayload.birth_registration_number = birthRegistrationNumber;
  if (bloodGroup) updatePayload.blood_group = bloodGroup;
  if (fullNameBn !== undefined) updatePayload.full_name_bn = fullNameBn || null;
  if (password) updatePayload.password_hash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

  updatePayload.last_updated = new Date().toISOString();

  const { data, error } = await supabase
    .from('cadets')
    .update(updatePayload)
    .eq('cadet_no', req.params.cadetNo)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (data.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const { password_hash, ...safe } = data[0];
  res.json({
    message: 'Cadet updated successfully',
    cadet: {
      ...safe,
      cadetNo: safe.cadet_no,
      rollSec: safe.roll_sec,
      photoUrl: safe.photo_url,
      presentAddress: safe.present_address || '',
      permanentAddress: safe.permanent_address || '',
      fathersName: safe.fathers_name || '',
      mothersName: safe.mothers_name || '',
      mobileWhatsapp: safe.mobile_whatsapp || '',
      lastUpdated: safe.last_updated,
      fullNameBn: safe.full_name_bn || '',
    },
  });
});

// Alias routes matching spec: /api/cadets
const apiCadetsHandler = async (req, res) => {
  const cadetNo = req.params.cadet_no;
  const { data, error } = await supabase.from('cadets').select('*').eq('cadet_no', cadetNo).limit(1);
  if (error) return res.status(500).json({ error: error.message });
  if (!data || data.length === 0) return res.status(404).json({ error: 'Cadet not found' });
  const { password_hash, ...safe } = data[0];
  res.json({
    cadet: {
      ...safe,
      cadetNo: safe.cadet_no,
      rollSec: safe.roll_sec,
      photoUrl: safe.photo_url,
      presentAddress: safe.present_address || '',
      permanentAddress: safe.permanent_address || '',
      fathersName: safe.fathers_name || '',
      mothersName: safe.mothers_name || '',
      mobileWhatsapp: safe.mobile_whatsapp || '',
      lastUpdated: safe.last_updated,
    },
  });
};

app.get('/api/cadets', async (req, res) => {
  const { data, error } = await supabase.from('cadets').select('*');
  if (error) return res.status(500).json({ error: error.message });
  const students = (data || []).map(({ password_hash, ...safe }) => ({
    ...safe,
    cadetNo: safe.cadet_no,
    rollSec: safe.roll_sec,
    photoUrl: safe.photo_url,
    presentAddress: safe.present_address || '',
    permanentAddress: safe.permanent_address || '',
    fathersName: safe.fathers_name || '',
    mothersName: safe.mothers_name || '',
    mobileWhatsapp: safe.mobile_whatsapp || '',
    lastUpdated: safe.last_updated,
  }));
  res.json({ students });
});

app.get('/api/cadets/:cadet_no', apiCadetsHandler);

app.put('/api/cadets/:cadet_no', verifyAdmin, upload.single('photo'), async (req, res) => {
  const { name, rollSec, batch, rank, shift, nationality, sex, photoUrl, password, presentAddress, permanentAddress, fathersName, mothersName, mobileWhatsapp, personalEmail, dateOfBirth, birthRegistrationNumber, bloodGroup } = req.body;
  const fullNameBn = req.body.fullNameBn !== undefined ? req.body.fullNameBn : req.body.full_name_bn;
  const updatePayload = {};
  if (name) updatePayload.name = name;
  if (rollSec) updatePayload.roll_sec = rollSec;
  if (batch) updatePayload.batch = batch;
  if (rank) updatePayload.rank = rank;
  if (shift) updatePayload.shift = shift;
  if (nationality) updatePayload.nationality = nationality;
  if (sex) updatePayload.sex = sex;
  if (req.file) updatePayload.photo_url = req.file.path;
  if (photoUrl) updatePayload.photo_url = photoUrl;
  if (presentAddress) updatePayload.present_address = presentAddress;
  if (permanentAddress) updatePayload.permanent_address = permanentAddress;
  if (fathersName) updatePayload.fathers_name = fathersName;
  if (mothersName) updatePayload.mothers_name = mothersName;
  if (mobileWhatsapp) updatePayload.mobile_whatsapp = mobileWhatsapp;
  if (personalEmail) updatePayload.personal_email = personalEmail;
  if (dateOfBirth) updatePayload.date_of_birth = dateOfBirth;
  if (birthRegistrationNumber) updatePayload.birth_registration_number = birthRegistrationNumber;
  if (bloodGroup) updatePayload.blood_group = bloodGroup;
  if (fullNameBn !== undefined) updatePayload.full_name_bn = fullNameBn || null;
  if (password) updatePayload.password_hash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);
  updatePayload.last_updated = new Date().toISOString();

  const { data, error } = await supabase
    .from('cadets')
    .update(updatePayload)
    .eq('cadet_no', req.params.cadet_no)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (data.length === 0) return res.status(404).json({ error: 'Cadet not found' });
  const { password_hash, ...safe } = data[0];
  res.json({ message: 'Cadet updated successfully', cadet: { ...safe, cadetNo: safe.cadet_no, rollSec: safe.roll_sec, photoUrl: safe.photo_url, presentAddress: safe.present_address || '', permanentAddress: safe.permanent_address || '', fathersName: safe.fathers_name || '', mothersName: safe.mothers_name || '', mobileWhatsapp: safe.mobile_whatsapp || '', lastUpdated: safe.last_updated } });
});

app.post('/api/cadets/:cadet_no/change-password', async (req, res) => {
  try {
    if (!req.user) return res.status(401).json({ error: 'Authentication required' });
    if (req.user.cadetNo !== req.params.cadet_no) return res.status(403).json({ error: 'You can only change your own password' });

    const { currentPassword, newPassword } = req.body;
    if (!newPassword || typeof newPassword !== 'string') {
      return res.status(400).json({ error: 'New password required' });
    }

    const { data: cadet, error: fetchErr } = await supabase
      .from('cadets')
      .select('password_hash')
      .eq('cadet_no', req.params.cadet_no)
      .single();

    if (fetchErr || !cadet) return res.status(404).json({ error: 'Cadet not found' });

    if (!currentPassword || typeof currentPassword !== 'string') {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
    const isCorrect = await bcrypt.compare(currentPassword, cadet.password_hash);
    if (!isCorrect) return res.status(401).json({ error: 'Current password is incorrect' });

    const newHash = await bcrypt.hash(newPassword, BCRYPT_SALT_ROUNDS);
    const { error: updateErr } = await supabase
      .from('cadets')
      .update({ password_hash: newHash, last_updated: new Date().toISOString() })
      .eq('cadet_no', req.params.cadet_no);

    if (updateErr) return res.status(500).json({ error: updateErr.message });

    res.json({ message: 'Password updated' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/cadets/:cadet_no', verifyAdmin, async (req, res) => {
  const { data: deleted, error } = await supabase
    .from('cadets')
    .delete({ eq: 'cadet_no', value: req.params.cadet_no })
    .select();
  if (error) return res.status(500).json({ error: error.message });
  if (!deleted || deleted.length === 0) return res.status(404).json({ error: 'Cadet not found' });
  res.json({ message: 'Cadet deleted successfully' });
});

// ---------- Password Reset Requests ----------

app.post('/api/password-reset-requests', async (req, res) => {
  const tsToken = req.body['cf-turnstile-response'] || req.body.turnstileToken;
  const tsOk = await verifyTurnstile(tsToken, req.ip);
  if (!tsOk) return res.status(400).json({ error: 'Captcha verification failed. Please refresh and try again.' });

  const { full_name, contact_email, cadet_no, description } = req.body;

  if (!full_name || !contact_email || !cadet_no || !description) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(contact_email)) {
    return res.status(400).json({ error: 'Invalid email format' });
  }

  const { data, error } = await supabase
    .from('password_reset_requests')
    .insert({
      full_name,
      contact_email,
      cadet_no,
      description,
      status: 'pending'
    })
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });

  res.status(201).json({ message: 'Password reset request submitted', request: data });
});

app.get('/api/password-reset-requests', verifyAdmin, async (req, res) => {
  const { data, error } = await supabase
    .from('password_reset_requests')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  res.json({ requests: data || [] });
});

app.put('/api/password-reset-requests/:id', verifyAdmin, async (req, res) => {
  const { id } = req.params;
  const { status, default_password } = req.body;

  // If resolving with a default password, reset the cadet's password
  if (status === 'resolved' && default_password) {
    // First fetch the request to get cadet_no and contact_email
    const { data: request, error: fetchError } = await supabase
      .from('password_reset_requests')
      .select('*')
      .eq('id', id)
      .single();

    if (fetchError || !request) {
      return res.status(404).json({ error: 'Request not found' });
    }

    const cadetNo = request.cadet_no;
    const requestEmail = (request.contact_email || '').trim().toLowerCase();

    if (!cadetNo) {
      return res.status(400).json({ error: 'Request missing cadet number' });
    }

    // Find the cadet by cadet_no
    const { data: cadet, error: cadetError } = await supabase
      .from('cadets')
      .select('*')
      .eq('cadet_no', cadetNo)
      .single();

    if (cadetError || !cadet) {
      return res.status(404).json({ error: 'No matching cadet found for this request' });
    }

    // Verify email matches (case-insensitive, trimmed) - match against personal_email or email
    const cadetEmail = (cadet.personal_email || cadet.email || '').trim().toLowerCase();
    if (requestEmail !== cadetEmail) {
      return res.status(400).json({ error: 'Cadet email does not match request email' });
    }

    // Hash the default password using the same method as /login
    const passwordHash = await bcrypt.hash(default_password, BCRYPT_SALT_ROUNDS);

    // Update the cadet's password_hash and last_updated
    const { error: updateError } = await supabase
      .from('cadets')
      .update({ password_hash: passwordHash, last_updated: new Date().toISOString() })
      .eq('cadet_no', cadetNo);

    if (updateError) {
      return res.status(500).json({ error: 'Failed to update cadet password' });
    }
  }

  // Update the request status
  const { data, error } = await supabase
    .from('password_reset_requests')
    .update({ status })
    .eq('id', id)
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Request not found' });

  res.json({ message: 'Request updated', request: data });
});

app.delete('/api/password-reset-requests/:id', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  const { data: deleted, error } = await supabase
    .from('password_reset_requests')
    .delete()
    .eq('id', id)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (!deleted || deleted.length === 0) return res.status(404).json({ error: 'Request not found' });

  res.json({ message: 'Request deleted successfully' });
});

// Send confirmation email for password reset request
app.post('/api/password-reset-requests/:id/send-confirmation-email', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  // Fetch the request
  const { data: request, error: fetchError } = await supabase
    .from('password_reset_requests')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !request) {
    return res.status(404).json({ error: 'Password reset request not found' });
  }

  // Check if request is resolved or password has been reset
  if (request.status !== 'resolved') {
    return res.status(400).json({ error: 'Password reset request must be resolved before sending confirmation email' });
  }

  try {
    const result = await sendPasswordResetConfirmationEmail({
      to: request.contact_email,
      fullName: request.full_name,
      cadetNo: request.cadet_no,
    });
    console.log('EmailJS confirmation sent ->', JSON.stringify({
      to: request.contact_email,
      status: result.status,
      text: result.text,
    }));
    res.json({
      message: 'Confirmation email sent successfully',
      emailjsStatus: result.status,
    });
  } catch (emailError) {
    console.error('EmailJS send error:', emailError.message);
    res.status(500).json({ error: 'Failed to send email: ' + emailError.message });
  }
});

//
// ============================================================================
// CADET ENLISTMENT INQUIRIES ENDPOINTS
// ============================================================================

// Public: Submit an enlistment inquiry
app.post('/api/enlistment-inquiries', async (req, res) => {
  const tsToken = req.body['cf-turnstile-response'] || req.body.turnstileToken;
  const tsOk = await verifyTurnstile(tsToken, req.ip);
  if (!tsOk) return res.status(400).json({ error: 'Captcha verification failed. Please refresh and try again.' });

  const { full_name, class_section, email, whatsapp, motivation } = req.body;

  if (!full_name || !class_section || !email || !whatsapp || !motivation) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Invalid email format' });
  }

  const { data, error } = await supabase
    .from('enlistment_inquiries')
    .insert({ full_name, class_section, email, whatsapp, motivation, status: 'pending' })
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });

  res.status(201).json({ message: 'Enlistment inquiry submitted successfully', inquiry: data });
});

// Admin: Get all enlistment inquiries
app.get('/api/enlistment-inquiries', verifyAdmin, async (req, res) => {
  const { data, error } = await supabase
    .from('enlistment_inquiries')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });

  res.json({ inquiries: data || [] });
});

// Admin: Update inquiry status
app.patch('/api/enlistment-inquiries/:id/status', verifyAdmin, async (req, res) => {
  const { id } = req.params;
  const { status } = req.body;

  if (!['pending', 'selected', 'rejected'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status value' });
  }

  const { data, error } = await supabase
    .from('enlistment_inquiries')
    .update({ status })
    .eq('id', id)
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Inquiry not found' });

  res.json({ message: 'Status updated successfully', inquiry: data });
});

// Admin: Delete an enlistment inquiry
app.delete('/api/enlistment-inquiries/:id', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  const { data, error } = await supabase
    .from('enlistment_inquiries')
    .delete()
    .eq('id', id)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (!data || data.length === 0) return res.status(404).json({ error: 'Inquiry not found' });

  res.json({ message: 'Inquiry deleted successfully' });
});

// Admin: Send selection email to a cadet
app.post('/api/enlistment-inquiries/:id/send-selection-email', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  // Fetch the inquiry
  const { data: inquiry, error: fetchError } = await supabase
    .from('enlistment_inquiries')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !inquiry) {
    return res.status(404).json({ error: 'Enlistment inquiry not found' });
  }

  // Only allow sending for pending or selected inquiries
  if (inquiry.status === 'rejected') {
    return res.status(400).json({ error: 'Cannot send selection email for rejected inquiry' });
  }

  try {
    const result = await sendSelectionEmail({
      to: inquiry.email,
      cadetName: inquiry.full_name,
      classSection: inquiry.class_section,
      whatsapp: inquiry.whatsapp,
    });

    // On success, update status to 'selected' and set emailed_at
    const { data: updated, error: updError } = await supabase
      .from('enlistment_inquiries')
      .update({ status: 'selected', emailed_at: new Date().toISOString() })
      .eq('id', id)
      .select()
      .single();

    if (updError) return res.status(500).json({ error: updError.message });

    console.log('EmailJS selection sent ->', JSON.stringify({
      to: inquiry.email,
      status: result.status,
      text: result.text,
    }));

    res.json({
      message: 'Selection email sent successfully',
      inquiry: updated,
      emailjsStatus: result.status,
    });
  } catch (emailError) {
    console.error('EmailJS send error:', emailError.message);
    res.status(500).json({ error: 'Failed to send email: ' + emailError.message });
  }
});

//
// ============================================================================
// CADET REGISTRATION REQUESTS ENDPOINTS
// ============================================================================

// Public: Submit a cadet registration request
app.post('/api/cadet-registration-requests', async (req, res) => {
  const tsToken = req.body['cf-turnstile-response'] || req.body.turnstileToken;
  const tsOk = await verifyTurnstile(tsToken, req.ip);
  if (!tsOk) return res.status(400).json({ error: 'Captcha verification failed. Please refresh and try again.' });

  const {
    full_name_en,
    full_name_bn,
    cadet_no,
    batch,
    roll_sec,
    rank,
    shift,
    nationality,
    sex,
    date_of_birth,
    birth_registration_number,
    blood_group,
    father_name,
    mother_name,
    father_mobile,
    mother_mobile,
    mobile_whatsapp,
    personal_email,
    present_address,
    permanent_address,
    password
  } = req.body;

  // Validate required fields (cadet_no is now optional; full_name_bn and personal_email are optional per schema)
  if (!full_name_en || !password || !batch || !roll_sec || !rank || !shift || !nationality || !sex || !date_of_birth || !birth_registration_number || !blood_group || !father_name || !mother_name || !father_mobile || !mother_mobile || !mobile_whatsapp || !present_address || !permanent_address) {
    return res.status(400).json({ error: 'All required fields must be provided' });
  }

  // Normalize cadet_no: empty string -> null
  const normalizedCadetNo = cadet_no && cadet_no.trim() ? cadet_no.trim() : null;

  // Check if cadet_no already exists in cadets table (only if provided)
  if (normalizedCadetNo) {
    const { data: existingCadet } = await supabase
      .from('cadets')
      .select('id')
      .eq('cadet_no', normalizedCadetNo)
      .limit(1);

    if (existingCadet && existingCadet.length > 0) {
      return res.status(409).json({ error: 'Cadet No already exists' });
    }

    // Check if cadet_no already has a pending request
    const { data: existingRequest } = await supabase
      .from('cadet_registration_requests')
      .select('id')
      .eq('cadet_no', normalizedCadetNo)
      .eq('status', 'pending')
      .limit(1);

    if (existingRequest && existingRequest.length > 0) {
      return res.status(409).json({ error: 'A pending registration request already exists for this Cadet No' });
    }
  }

  // Hash password with bcrypt (10 rounds) - column is named `password` in the schema
  const passwordHash = await bcrypt.hash(password, BCRYPT_SALT_ROUNDS);

  const { data, error } = await supabase
    .from('cadet_registration_requests')
    .insert({
      full_name_en,
      full_name_bn: full_name_bn || null,
      cadet_no: normalizedCadetNo,
      batch,
      roll_sec,
      rank,
      shift,
      nationality,
      sex,
      date_of_birth: date_of_birth || null,
      birth_registration_number: birth_registration_number.trim(),
      blood_group: blood_group.trim(),
      father_name,
      mother_name,
      father_mobile,
      mother_mobile,
      mobile_whatsapp,
      present_address: present_address.trim(),
      permanent_address: permanent_address.trim(),
      personal_email: personal_email || null,
      password: passwordHash,
      status: 'pending'
    })
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });

  res.status(201).json({ message: 'Registration request submitted successfully', request: data });
});

// Admin: Get all cadet registration requests
app.get('/api/admin/cadet-registration-requests', verifyAdmin, async (req, res) => {
  const { data, error } = await supabase
    .from('cadet_registration_requests')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  res.json({ requests: data || [] });
});

// Admin: Approve a cadet registration request - creates cadet in cadets table
app.post('/api/admin/cadet-registration-requests/:id/approve', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  // Fetch the request
  const { data: request, error: fetchError } = await supabase
    .from('cadet_registration_requests')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !request) {
    return res.status(404).json({ error: 'Registration request not found' });
  }

  if (request.status !== 'pending') {
    return res.status(400).json({ error: 'Only pending requests can be approved' });
  }

  // Block approval if cadet_no is empty — the cadets table requires a cadet_no
  const trimmedCadetNo = request.cadet_no ? String(request.cadet_no).trim() : '';
  if (!trimmedCadetNo) {
    return res.status(400).json({ error: 'Please assign a Cadet No. before approving this registration request.' });
  }

  // Check if cadet_no already exists in cadets table
  const { data: existingCadet } = await supabase
    .from('cadets')
    .select('id')
    .eq('cadet_no', trimmedCadetNo)
    .limit(1);

  if (existingCadet && existingCadet.length > 0) {
    return res.status(409).json({ error: 'Cadet No already exists in cadets table' });
  }

  // Create cadet in cadets table with exact column mapping
  // Note: cadets table uses `name`, `fathers_name`, `mothers_name`
  // cadet_registration_requests uses `full_name_en`, `father_name`, `mother_name`
  // cadet_registration_requests uses `password` column (bcrypt hash)
  const { data: cadet, error: insertError } = await supabase
    .from('cadets')
    .insert({
      name: request.full_name_en,
      cadet_no: trimmedCadetNo,
      password_hash: request.password, // cadet_registration_requests uses `password` column
      roll_sec: request.roll_sec,
      batch: request.batch,
      rank: request.rank,
      shift: request.shift,
      nationality: request.nationality,
      sex: request.sex,
      photo_url: request.photo_url || '',
      date_of_birth: request.date_of_birth || null,
      birth_registration_number: request.birth_registration_number || null,
      blood_group: request.blood_group || null,
      fathers_name: request.father_name,
      mothers_name: request.mother_name,
      father_mobile: request.father_mobile,
      mother_mobile: request.mother_mobile,
      mobile_whatsapp: request.mobile_whatsapp,
      present_address: request.present_address || '',
      permanent_address: request.permanent_address || '',
      personal_email: request.personal_email || '',
      full_name_bn: request.full_name_bn || null,
      is_admin: false
    })
    .select()
    .single();

  if (insertError) return res.status(500).json({ error: insertError.message });

  // Update request status to approved
  const { data: updatedRequest, error: updateError } = await supabase
    .from('cadet_registration_requests')
    .update({
      status: 'approved',
      reviewed_at: new Date().toISOString()
    })
    .eq('id', id)
    .select()
    .single();

  if (updateError) return res.status(500).json({ error: updateError.message });

  // Send account_created email (non-failure path — don't block approval on email errors)
  trySendRegistrationEmail({ request: updatedRequest, type: 'account_created' }).catch(err => {
    console.error('Failed to send approval email:', err);
  });

  res.json({
    message: 'Registration request approved and cadet created',
    cadet,
    request: updatedRequest
  });
});

// Admin: Reject a cadet registration request
app.post('/api/admin/cadet-registration-requests/:id/reject', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  const { data: request, error: fetchError } = await supabase
    .from('cadet_registration_requests')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !request) {
    return res.status(404).json({ error: 'Registration request not found' });
  }

  if (request.status !== 'pending') {
    return res.status(400).json({ error: 'Only pending requests can be rejected' });
  }

  const { data: updatedRequest, error: updateError } = await supabase
    .from('cadet_registration_requests')
    .update({
      status: 'rejected',
      reviewed_at: new Date().toISOString()
    })
    .eq('id', id)
    .select()
    .single();

  if (updateError) return res.status(500).json({ error: updateError.message });

  // Send rejected email (non-failure path — don't block rejection on email errors)
  trySendRegistrationEmail({ request: updatedRequest, type: 'rejected' }).catch(err => {
    console.error('Failed to send rejection email:', err);
  });

  res.json({ message: 'Registration request rejected', request: updatedRequest });
});

// Admin: Send email for a cadet registration request (manual trigger)
app.post('/api/admin/cadet-registration-requests/:id/send-email', verifyAdmin, async (req, res) => {
  const { id } = req.params;
  let { type } = req.body; // 'account_created' | 'rejected'

  // Tolerate the "approved" alias so callers sending type:'approved' get the
  // account_created email. Anything else is rejected below.
  if (type === 'approved') {
    type = 'account_created';
  }

  if (!type || !['account_created', 'rejected'].includes(type)) {
    return res.status(400).json({ error: 'Invalid or missing type. Must be "account_created" or "rejected"' });
  }

  const { data: request, error: fetchError } = await supabase
    .from('cadet_registration_requests')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !request) {
    return res.status(404).json({ error: 'Registration request not found' });
  }

  const personalEmail = request.personal_email || request.email;
  if (!personalEmail) {
    return res.status(400).json({ error: 'No personal email on this request' });
  }

  const cadetName = request.full_name_en;
  const cadetNo = request.cadet_no;

  let result;
  if (type === 'account_created') {
    result = await sendGasEmail({
      type: 'account_created',
      to: personalEmail,
      cadetName,
      cadetNo,
    });
  } else {
    result = await sendGasEmail({
      type: 'rejected',
      to: personalEmail,
      cadetName,
      cadetNo,
    });
  }

  if (!result.ok) {
    return res.status(500).json({ error: result.error || 'Failed to send email' });
  }

  res.json({ message: 'Email sent successfully' });
});

// Admin: Delete a cadet registration request
app.delete('/api/admin/cadet-registration-requests/:id', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  const { data: deleted, error } = await supabase
    .from('cadet_registration_requests')
    .delete()
    .eq('id', id)
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (!deleted || deleted.length === 0) return res.status(404).json({ error: 'Registration request not found' });

  res.json({ message: 'Registration request deleted successfully' });
});

// Admin: Edit a cadet registration request (all fields except status/reviewed_at/photo_url)
app.patch('/api/admin/cadet-registration-requests/:id', verifyAdmin, async (req, res) => {
  const { id } = req.params;

  // Fetch the existing request
  const { data: request, error: fetchError } = await supabase
    .from('cadet_registration_requests')
    .select('*')
    .eq('id', id)
    .single();

  if (fetchError || !request) {
    return res.status(404).json({ error: 'Registration request not found' });
  }

  // Allowed editable fields and their trim behavior
  const editableFields = [
    'cadet_no', 'full_name_en', 'full_name_bn', 'batch', 'roll_sec',
    'rank', 'shift', 'nationality', 'sex', 'present_address',
    'permanent_address', 'father_name', 'mother_name',
    'father_mobile', 'mother_mobile', 'mobile_whatsapp', 'personal_email',
    'date_of_birth', 'birth_registration_number', 'blood_group'
  ];

  const update = {};
  for (const field of editableFields) {
    if (req.body[field] !== undefined) {
      const value = req.body[field];
      if (field === 'cadet_no' || field === 'personal_email' || field === 'date_of_birth' || field === 'birth_registration_number' || field === 'blood_group') {
        // Optional fields: allow null or empty string; normalize empty to null
        update[field] = value && String(value).trim() ? String(value).trim() : null;
      } else {
        // Required fields: must be a non-empty string after trim
        if (!value || !String(value).trim()) {
          return res.status(400).json({ error: field + ' cannot be empty' });
        }
        update[field] = String(value).trim();
      }
    }
  }

  if (Object.keys(update).length === 0) {
    return res.status(400).json({ error: 'No valid fields provided to update' });
  }

  // If cadet_no is being set, check it doesn't already exist in another request
  if (update.cadet_no !== null && update.cadet_no !== undefined) {
    const { data: existingReq } = await supabase
      .from('cadet_registration_requests')
      .select('id')
      .eq('cadet_no', update.cadet_no)
      .neq('id', id)
      .limit(1);
    if (existingReq && existingReq.length > 0) {
      return res.status(409).json({ error: 'Cadet No is already assigned to another registration request' });
    }
    // Only check cadets table if the cadet_no is actually changing (different from current request)
    const currentCadetNo = request.cadet_no ? String(request.cadet_no).trim() : '';
    const newCadetNo = String(update.cadet_no).trim();
    if (newCadetNo !== currentCadetNo) {
      const { data: existingCadet } = await supabase
        .from('cadets')
        .select('id')
        .eq('cadet_no', update.cadet_no)
        .limit(1);
      if (existingCadet && existingCadet.length > 0) {
        return res.status(409).json({ error: 'Cadet No already exists in cadets' });
      }
    }
  }

  const { data: updatedRequest, error: updateError } = await supabase
    .from('cadet_registration_requests')
    .update(update)
    .eq('id', id)
    .select()
    .single();

  if (updateError) return res.status(500).json({ error: updateError.message });

  res.json({ message: 'Registration request updated successfully', request: updatedRequest });
});

// Toggle a cadet's admin flag. Only admins may promote/demote.
// Pass { is_admin: true/false }, or omit to toggle the current value.
async function toggleAdminStatus(cadetNo, req, res) {
  const { data: rows, error } = await supabase
    .from('cadets')
    .select('is_admin')
    .eq('cadet_no', cadetNo)
    .limit(1);

  if (error) return res.status(500).json({ error: error.message });
  if (!rows || rows.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const current = Boolean(rows[0].is_admin);
  const target = typeof req.body.is_admin === 'boolean' ? req.body.is_admin : !current;

  const { data, error: updErr } = await supabase
    .from('cadets')
    .update({ is_admin: target, last_updated: new Date().toISOString() })
    .eq('cadet_no', cadetNo)
    .select()
    .limit(1);

  if (updErr) return res.status(500).json({ error: updErr.message });
  if (!data || data.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const { password_hash, ...safe } = data[0];
  res.json({
    message: target ? 'Cadet promoted to admin' : 'Cadet demoted from admin',
    cadet: { ...safe, cadetNo: safe.cadet_no, is_admin: target },
  });
}

app.put('/students/:cadetNo/promote', verifyAdmin, (req, res) => {
  toggleAdminStatus(req.params.cadetNo, req, res);
});

// Alias route matching spec: /api/cadets/:cadet_no/promote
app.put('/api/cadets/:cadet_no/promote', verifyAdmin, (req, res) => {
  toggleAdminStatus(req.params.cadet_no, req, res);
});

app.delete('/students/:cadetNo', verifyAdmin, async (req, res) => {
  const { data: deleted, error } = await supabase
    .from('cadets')
    .delete({ eq: 'cadet_no', value: req.params.cadetNo })
    .select();

  if (error) return res.status(500).json({ error: error.message });
  if (!deleted || deleted.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  res.json({ message: 'Cadet deleted successfully' });
});

// ---------- Flight Days & Attendance ----------

app.post('/api/flight-days', async (req, res) => {
  const { date } = req.body;
  if (!date) return res.status(400).json({ error: 'date is required' });

  const { data, error } = await supabase
    .from('flight_days')
    .insert({ date })
    .select();

  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json({ message: 'Flight day added', flightDay: data[0] });
});

app.get('/api/flight-days', async (req, res) => {
  const { data, error } = await supabase
    .from('flight_days')
    .select('*')
    .order('date', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  res.json({ flightDays: data || [] });
});

app.delete('/api/flight-days/:id', verifyAdmin, async (req, res) => {
  const { data: row } = await supabase
    .from('flight_days')
    .select('id, date')
    .eq('id', req.params.id)
    .maybeSingle();

  if (!row) return res.status(404).json({ error: 'Flight day not found' });

  const { error } = await supabase
    .from('flight_days')
    .delete()
    .eq('id', req.params.id);

  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Flight day deleted', deleted: true, date: row.date });
});

app.post('/api/attendance', async (req, res) => {
  const records = req.body;
  if (!Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: 'Expected a non-empty array of attendance records' });
  }

  const { data, error } = await supabase
    .from('attendance')
    .upsert(records, { onConflict: 'cadet_id,flight_day_id' })
    .select();

  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: `${data.length} attendance record(s) upserted`, records: data });
});

app.get('/api/attendance/flight-day/:flight_day_id', async (req, res) => {
  const { data, error } = await supabase
    .from('attendance')
    .select('*')
    .eq('flight_day_id', req.params.flight_day_id)
    .order('id');

  if (error) return res.status(500).json({ error: error.message });
  res.json({ attendance: data || [] });
});

app.get('/api/attendance/:cadet_id', async (req, res) => {
  const { data, error } = await supabase
    .from('attendance')
    .select('*, flight_days(*)')
    .eq('cadet_id', req.params.cadet_id)
    .order('id');

  if (error) return res.status(500).json({ error: error.message });

  const records = (data || []).map(r => ({
    ...r,
    date: r.flight_days ? r.flight_days.date : null,
  }));

  res.json({ attendance: records });
});

app.get('/api/admin/attendance-summary', verifyAdmin, async (req, res) => {
  const [cadetsRes, flightDaysRes, attendanceRes] = await Promise.all([
    supabase.from('cadets').select('id, name, cadet_no, roll_sec, batch, rank, shift, nationality, sex, photo_url, is_admin'),
    supabase.from('flight_days').select('id'),
    supabase.from('attendance').select('*'),
  ]);

  if (cadetsRes.error) return res.status(500).json({ error: cadetsRes.error.message });
  if (flightDaysRes.error) return res.status(500).json({ error: flightDaysRes.error.message });
  if (attendanceRes.error) return res.status(500).json({ error: attendanceRes.error.message });

  const totalFlightDays = (flightDaysRes.data || []).length;
  const allAttendance = attendanceRes.data || [];

  const summary = (cadetsRes.data || []).map(cadet => {
    const cadetRecords = allAttendance.filter(a => a.cadet_id === cadet.id);
    const present = cadetRecords.filter(a => a.status === 'Present').length;
    const absent = cadetRecords.filter(a => a.status === 'Absent').length;
    const suspended = cadetRecords.filter(a => a.status === 'Suspended').length;
    const attendancePct = totalFlightDays > 0 ? Math.round((present / totalFlightDays) * 100) : 0;

    return {
      cadetId: cadet.id,
      name: cadet.name,
      cadetNo: cadet.cadet_no,
      rollSec: cadet.roll_sec,
      batch: cadet.batch,
      rank: cadet.rank,
      shift: cadet.shift,
      present,
      absent,
      suspended,
      totalMarked: cadetRecords.length,
      totalFlightDays,
      attendancePercentage: attendancePct,
    };
  });

  res.json({ totalFlightDays, summary });
});

//
// ============================================================================
// AUTOMATED EMAIL-OTP PASSWORD RESET LANE (GAS relay)
// ============================================================================

// GAS Web App relay helper - unified for OTP, account_created, and rejected emails
// For non-OTP types the payload sent to GAS is EXACTLY:
//   { secret, type: 'account_created' | 'rejected', to, cadet_name, cadet_no }
async function sendGasEmail({ type, to, cadetName, cadetNo, otp }) {
  const gasUrl = process.env.GAS_WEBAPP_URL;
  const gasSecret = process.env.GAS_SHARED_SECRET;

  if (!gasUrl || !gasSecret) {
    console.error('GAS_WEBAPP_URL or GAS_SHARED_SECRET not configured');
    return { ok: false, error: 'Email service not configured' };
  }

  const payload = {
    secret: gasSecret,
    type, // 'otp' | 'account_created' | 'rejected'
    to,
    cadet_name: cadetName,
    cadet_no: cadetNo,
  };

  if (type === 'otp') {
    payload.otp = String(otp);
  }

  try {
    const res = await fetch(gasUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    const result = await res.json().catch(() => ({}));

    if (!res.ok || result.ok !== true) {
      // Log the failure context but NEVER log the request payload (it holds the secret).
      // The parsed result carries GAS's own error text, which is safe to log.
      const gasErrorText = result.error || result.message || (typeof result === 'string' ? result : JSON.stringify(result));
      console.error('GAS relay failed: HTTP', res.status, 'url', res.url || gasUrl, 'gas_error', gasErrorText);
      return { ok: false, error: gasErrorText || 'Failed to send email via relay' };
    }

    return { ok: true };
  } catch (err) {
    console.error('GAS relay network error:', err.message, 'url', gasUrl);
    return { ok: false, error: 'Network error sending email' };
  }
}

// Backward-compatible wrapper for existing OTP calls
async function sendOtpViaGAS({ to, cadetName, cadetNo, otp }) {
  return sendGasEmail({ type: 'otp', to, cadetName, cadetNo, otp });
}

// Non-fatal email sender for registration notifications (approve/reject)
// Returns { ok: boolean, error?: string } but never throws
async function trySendRegistrationEmail({ request, type }) {
  const personalEmail = request.personal_email || request.email;
  const cadetName = request.full_name_en;
  const cadetNo = request.cadet_no;

  if (!personalEmail) {
    console.log('Registration email skipped: no personal_email on request', request.id);
    return { ok: false, error: 'No personal_email' };
  }

  if (type === 'account_created') {
    return sendGasEmail({
      type: 'account_created',
      to: personalEmail,
      cadetName,
      cadetNo,
    });
  } else if (type === 'rejected') {
    return sendGasEmail({
      type: 'rejected',
      to: personalEmail,
      cadetName,
      cadetNo,
    });
  }

  return { ok: false, error: 'Unknown email type' };
}

// SHA-256 hash for OTP storage
async function hashOtp(otp) {
  const encoder = new TextEncoder();
  const data = encoder.encode(String(otp));
  const hashBuffer = await nodeCrypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---- Password-reset OTP tickets (stateless, HMAC-signed, 10-min TTL) ----
// Issued by /email/check, consumed by /email/send-otp.
// Tickets survive Render restarts because nothing is stored — the server signs
// the payload with RESET_TICKET_SECRET and verifies it on consumption.
const RESET_TICKET_TTL_MS = 10 * 60 * 1000; // 10 minutes
const checkRate = new Map(); // key -> [timestamps]
const CHECK_RATE_LIMIT = 10; // per key per 10 min

const resetTicketSecret = process.env.RESET_TICKET_SECRET || nodeCrypto.randomBytes(32).toString('hex');
if (!process.env.RESET_TICKET_SECRET) {
  console.warn('RESET_TICKET_SECRET is not set; using an ephemeral in-memory secret. ' +
    'Reset tickets will not survive a process restart. Set RESET_TICKET_SECRET in your environment.');
}

function base64urlEncode(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function issueResetTicket(cadetNo, personalEmail, ip) {
  const payload = {
    cadet_no: cadetNo,
    personal_email: personalEmail,
    ip,
    exp: Date.now() + RESET_TICKET_TTL_MS,
    jti: nodeCrypto.randomBytes(8).toString('hex'),
  };
  const data = base64urlEncode(Buffer.from(JSON.stringify(payload), 'utf8'));
  const sig = base64urlEncode(nodeCrypto.createHmac('sha256', resetTicketSecret).update(data).digest());
  return data + '.' + sig;
}

// Stateless check: verify HMAC signature (constant-time), expiry, and that the
// embedded cadet_no / personal_email / ip match the current request. No used-
// state to track; the 3-per-10-min send-otp rate limit caps replay within the
// window, and a fresh /check mints a new ticket per cycle.
function consumeResetTicket(token, cadetNo, personalEmail, ip) {
  const mismatch = { ok: false, status: 403, error: 'Verification ticket does not match this request. Please re-enter your details and continue.' };
  if (!token) return { ok: false, status: 400, error: 'Verification ticket missing. Please re-verify your details.' };
  const parts = String(token).trim().split('.');
  if (parts.length !== 2) return mismatch;
  const [data, sig] = parts;
  const expected = nodeCrypto.createHmac('sha256', resetTicketSecret).update(data).digest();
  let provided;
  try {
    provided = Buffer.from(sig, 'base64url');
  } catch (e) {
    return mismatch;
  }
  if (provided.length !== expected.length || !nodeCrypto.timingSafeEqual(provided, expected)) {
    return mismatch;
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
  } catch (e) {
    return mismatch;
  }
  if (typeof payload.exp !== 'number' || Date.now() > payload.exp) {
    return { ok: false, status: 403, error: 'Verification ticket expired. Please re-enter your details and continue.' };
  }
  if (payload.cadet_no !== cadetNo || payload.personal_email !== personalEmail || payload.ip !== ip) {
    return mismatch;
  }
  return { ok: true };
}

function checkRateLimited(key, limit = CHECK_RATE_LIMIT) {
  const now = Date.now();
  const windowMs = 10 * 60 * 1000;
  const recent = (checkRate.get(key) || []).filter(t => now - t < windowMs);
  if (recent.length >= limit) {
    checkRate.set(key, recent);
    return true;
  }
  recent.push(now);
  checkRate.set(key, recent);
  // Cap stored timestamps so a hostile client can't inflate memory.
  if (recent.length > limit * 2) checkRate.set(key, recent.slice(-limit));
  return false;
}

// A. POST /api/password-reset/email/check
// Verify cadet exists and personal_email matches
app.post('/api/password-reset/email/check', async (req, res) => {
  const tsToken = req.body['cf-turnstile-response'] || req.body.turnstileToken;
  const tsOk = await verifyTurnstile(tsToken, req.ip);
  if (!tsOk) return res.status(400).json({ error: 'Captcha verification failed. Please refresh and try again.' });

  const { cadet_no, personal_email } = req.body;

  if (!cadet_no || !personal_email) {
    return res.status(400).json({ error: 'Cadet No. and registered email are required' });
  }

  // Per-IP + per-email rate limit
  const rawEmail = String(personal_email).trim().toLowerCase();
  if (checkRateLimited(`check:ip:${req.ip}`) || checkRateLimited(`check:email:${rawEmail}`)) {
    return res.status(429).json({ error: 'Too many requests. Please wait a few minutes and try again.' });
  }

  const normalizedCadetNo = String(cadet_no).trim();
  const normalizedEmail = String(personal_email).trim().toLowerCase();

  try {
    const { data: cadet, error } = await supabase
      .from('cadets')
      .select('*')
      .eq('cadet_no', normalizedCadetNo)
      .single();

    if (error) {
      console.error('/check Supabase query error:', error.code, error.message, error.hint || '');
      return res.status(500).json({ error: 'Server error' });
    }
    if (!cadet) {
      console.log(`/check: no cadets row for cadet_no=${normalizedCadetNo}`);
      return res.status(404).json({ error: 'Cadet No. or registered email does not match our records.' });
    }

    // registered email = personal_email || email
    const registeredEmail = (cadet.personal_email || cadet.email || '').trim().toLowerCase();

    if (!registeredEmail) {
      return res.status(400).json({ error: 'No registered email on file. Use manual reset or contact Admin at 01897268303.' });
    }

    if (registeredEmail !== normalizedEmail) {
      return res.status(400).json({ error: 'Cadet No. or registered email does not match our records.' });
    }

    // Issue a short-lived, HMAC-signed reset ticket bound to this
    // cadet/email/IP so /send-otp can be called without a fresh
    // reset ticket. Stateless: survives process restarts.
    const otpTicket = issueResetTicket(normalizedCadetNo, registeredEmail, req.ip);

    return res.json({
      success: true,
      name: cadet.name,
      otp_ticket: otpTicket,
      message: 'Details verified. Proceed to verification page.',
    });
  } catch (err) {
    console.error('/check error:', err.message);
    return res.status(500).json({ error: 'Server error' });
  }
});

// B. POST /api/password-reset/email/send-otp
// Re-validate cadet + name match, rate-limit 3/15min, generate OTP, hash & store, send via GAS
app.post('/api/password-reset/email/send-otp', async (req, res) => {
  const { cadet_no, full_name, otp_ticket } = req.body;

  if (!cadet_no || !full_name) {
    return res.status(400).json({ error: 'Cadet No. and full name are required' });
  }

  const normalizedCadetNo = String(cadet_no).trim();
  const normalizedName = String(full_name).trim().toLowerCase().replace(/\s+/g, ' ');

  try {
    const { data: cadet, error } = await supabase
      .from('cadets')
      .select('*')
      .eq('cadet_no', normalizedCadetNo)
      .single();

    if (error) {
      console.error('/send-otp Supabase query error:', error.code, error.message, error.hint || '');
      return res.status(500).json({ error: 'Server error' });
    }
    if (!cadet) {
      console.log(`/send-otp: no cadets row for cadet_no=${normalizedCadetNo}`);
      return res.status(400).json({ error: 'Cadet No. or full name does not match our records.' });
    }

    // Case-insensitive, trimmed, whitespace-collapsed name match
    const dbName = (cadet.name || '').trim().toLowerCase().replace(/\s+/g, ' ');
    if (dbName !== normalizedName) {
      return res.status(400).json({ error: 'Cadet No. or full name does not match our records.' });
    }

    const registeredEmail = (cadet.personal_email || cadet.email || '').trim().toLowerCase();
    if (!registeredEmail) {
      return res.status(400).json({ error: 'No registered email on file. Use manual reset or contact Admin at 01897268303.' });
    }

    // Require a valid, unexpired reset ticket minted by /check.
    const ticket = consumeResetTicket(String(otp_ticket || '').trim(), normalizedCadetNo, registeredEmail, req.ip);
    if (!ticket.ok) {
      return res.status(ticket.status).json({ error: ticket.error });
    }

    // Rate limit: 3 sends per cadet_no per 10 minutes (matches ticket TTL)
    const tenMinAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    const { data: recentOtps, error: rateErr } = await supabase
      .from('password_reset_otps')
      .select('id', { count: 'exact' })
      .eq('cadet_no', normalizedCadetNo)
      .gte('created_at', tenMinAgo);

    if (rateErr) {
      console.error('Rate limit check error:', rateErr.message);
    } else if (recentOtps && recentOtps.length >= 3) {
      return res.status(429).json({ error: 'Too many requests. Please wait 10 minutes before requesting another code.' });
    }

    // Generate 6-digit OTP
    const otp = nodeCrypto.randomInt(100000, 999999);
    const otpHash = await hashOtp(otp);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    // Store in password_reset_otps
    const { error: insertErr } = await supabase
      .from('password_reset_otps')
      .insert({
        cadet_no: normalizedCadetNo,
        personal_email: registeredEmail,
        otp_hash: otpHash,
        expires_at: expiresAt,
        attempts: 0,
        verified: false,
      });

    if (insertErr) {
      console.error('OTP insert error:', insertErr.message);
      return res.status(500).json({ error: 'Failed to create verification code' });
    }

    // Send via GAS
    const gasResult = await sendOtpViaGAS({
      to: registeredEmail,
      cadetName: cadet.name,
      cadetNo: normalizedCadetNo,
      otp,
    });

    if (!gasResult.ok) {
      console.error('GAS send failed:', gasResult.error);
      return res.status(500).json({ error: 'Failed to send verification code. Please try again.' });
    }

    // Mask email for response
    const [local, domain] = registeredEmail.split('@');
    const maskedLocal = local.length > 2 ? local[0] + '*'.repeat(local.length - 2) + local[local.length - 1] : local[0] + '**';
    const maskedEmail = maskedLocal + '@' + domain;

    return res.json({
      success: true,
      masked_email: maskedEmail,
      message: 'Verification code sent to your registered email.',
    });
  } catch (err) {
    console.error('/send-otp error:', err.message);
    return res.status(500).json({ error: 'Server error' });
  }
});

// C. POST /api/password-reset/email/verify-otp
// Verify OTP, max 5 attempts, issue reset_token (15 min)
app.post('/api/password-reset/email/verify-otp', async (req, res) => {
  const { cadet_no, otp } = req.body;

  if (!cadet_no || !otp) {
    return res.status(400).json({ error: 'Cadet No. and verification code are required' });
  }

  const normalizedCadetNo = String(cadet_no).trim();
  const providedOtp = String(otp).trim();

  if (!/^\d{6}$/.test(providedOtp)) {
    return res.status(400).json({ error: 'Invalid verification code format' });
  }

  try {
    // Get latest non-expired OTP row
    const now = new Date().toISOString();
    const { data: otpRows, error } = await supabase
      .from('password_reset_otps')
      .select('*')
      .eq('cadet_no', normalizedCadetNo)
      .gte('expires_at', now)
      .eq('verified', false)
      .order('created_at', { ascending: false })
      .limit(1);

    if (error || !otpRows || otpRows.length === 0) {
      return res.status(400).json({ error: 'Verification code expired or invalid.' });
    }

    const otpRow = otpRows[0];

    // Max 5 attempts
    if (otpRow.attempts >= 5) {
      return res.status(429).json({ error: 'Too many attempts. Please request a new code.' });
    }

    // Verify OTP
    const providedHash = await hashOtp(providedOtp);
    if (providedHash !== otpRow.otp_hash) {
      // Increment attempts
      await supabase
        .from('password_reset_otps')
        .update({ attempts: otpRow.attempts + 1 })
        .eq('id', otpRow.id);

      return res.status(400).json({ error: 'Invalid verification code.' });
    }

    // Success - mark verified, issue reset_token
    const resetToken = nodeCrypto.randomBytes(32).toString('hex');
    const resetTokenExpiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    const { error: updateErr } = await supabase
      .from('password_reset_otps')
      .update({
        verified: true,
        reset_token: resetToken,
        reset_token_expires_at: resetTokenExpiresAt,
      })
      .eq('id', otpRow.id);

    if (updateErr) {
      console.error('OTP verify update error:', updateErr.message);
      return res.status(500).json({ error: 'Failed to verify code' });
    }

    return res.json({
      success: true,
      reset_token: resetToken,
    });
  } catch (err) {
    console.error('/verify-otp error:', err.message);
    return res.status(500).json({ error: 'Server error' });
  }
});

// D. POST /api/password-reset/email/reset
// Validate token (exists, verified, unexpired), password rules, update cadet password_hash, invalidate OTP row
app.post('/api/password-reset/email/reset', async (req, res) => {
  const { reset_token, new_password, confirm_password } = req.body;

  if (!reset_token || !new_password || !confirm_password) {
    return res.status(400).json({ error: 'All fields are required' });
  }

  if (new_password !== confirm_password) {
    return res.status(400).json({ error: 'Passwords do not match' });
  }

  // Password rules: min 8, upper, lower, number, special
  if (new_password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
  if (!/[A-Z]/.test(new_password)) {
    return res.status(400).json({ error: 'Password must contain at least one uppercase letter' });
  }
  if (!/[a-z]/.test(new_password)) {
    return res.status(400).json({ error: 'Password must contain at least one lowercase letter' });
  }
  if (!/[0-9]/.test(new_password)) {
    return res.status(400).json({ error: 'Password must contain at least one number' });
  }
  if (!/[^A-Za-z0-9]/.test(new_password)) {
    return res.status(400).json({ error: 'Password must contain at least one special character' });
  }

  try {
    // Find valid, verified, unexpired OTP row with this reset_token
    const now = new Date().toISOString();
    const { data: otpRows, error } = await supabase
      .from('password_reset_otps')
      .select('*')
      .eq('reset_token', reset_token)
      .eq('verified', true)
      .gte('reset_token_expires_at', now)
      .order('created_at', { ascending: false })
      .limit(1);

    if (error || !otpRows || otpRows.length === 0) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }

    const otpRow = otpRows[0];
    const cadetNo = otpRow.cadet_no;

    // Hash new password with bcrypt (same as login)
    const passwordHash = await bcrypt.hash(new_password, BCRYPT_SALT_ROUNDS);

    // Update cadet password_hash
    const { error: updateErr } = await supabase
      .from('cadets')
      .update({ password_hash: passwordHash, last_updated: new Date().toISOString() })
      .eq('cadet_no', cadetNo);

    if (updateErr) {
      console.error('Password update error:', updateErr.message);
      return res.status(500).json({ error: 'Failed to update password' });
    }

    // Invalidate OTP row (delete or mark used)
    await supabase
      .from('password_reset_otps')
      .delete()
      .eq('id', otpRow.id);

    return res.json({
      success: true,
      message: 'Password updated. Redirecting to login.',
    });
  } catch (err) {
    console.error('/reset error:', err.message);
    return res.status(500).json({ error: 'Server error' });
  }
});

// ---------- Cadet Skills & Readiness ----------

const CADET_SKILL_KEYS = [
  'drill_bearing',
  'aviation_knowledge',
  'physical_fitness',
  'marksmanship',
  'fieldcraft_navigation',
  'leadership_command',
  'discipline_conduct',
  'first_aid_service',
];

function parseSkillPayload(body) {
  const scores = {};
  for (const key of CADET_SKILL_KEYS) {
    const raw = body ? body[key] : undefined;
    if (raw === undefined || raw === null || raw === '') return { invalid: key, scores };
    const value = Number(raw);
    if (!Number.isInteger(value) || value < 0 || value > 100) return { invalid: key, scores };
    scores[key] = value;
  }
  return { invalid: null, scores };
}

app.get('/api/admin/cadet-skills', verifyAdmin, async (req, res) => {
  const [cadetsRes, skillsRes] = await Promise.all([
    supabase.from('cadets').select('id, name, cadet_no, roll_sec, batch, rank, shift, is_admin')
      .order('cadet_no', { ascending: true }),
    supabase.from('cadet_skills').select('*'),
  ]);

  if (cadetsRes.error) return res.status(500).json({ error: cadetsRes.error.message });
  if (skillsRes.error) return res.status(500).json({ error: skillsRes.error.message });

  const skillsByNo = {};
  (skillsRes.data || []).forEach(s => { skillsByNo[s.cadet_no] = s; });

  const cadets = (cadetsRes.data || []).map(c => {
    // A cadet with a null/empty cadet_no is still listed but cannot be saved.
    const rawNo = c.cadet_no;
    const hasNo = rawNo != null && String(rawNo).trim() !== '';
    const no = hasNo ? rawNo : null;
    const record = hasNo ? skillsByNo[rawNo] || null : null;
    return {
      id: c.id,
      name: c.name,
      cadet_no: no,
      roll_sec: c.roll_sec,
      batch: c.batch,
      rank: c.rank,
      shift: c.shift,
      is_admin: c.is_admin,
      hasRecord: Boolean(record),
      editable: Boolean(hasNo),
      skills: record,
    };
  });

  res.json({ message: 'Cadet skills loaded', cadets });
});

app.get('/api/admin/cadet-skills/:cadet_no', verifyAdmin, async (req, res) => {
  const cadetNo = req.params.cadet_no;

  const cadetRes = await supabase.from('cadets').select('id, name, cadet_no, roll_sec, rank').eq('cadet_no', cadetNo).limit(1);
  if (cadetRes.error) return res.status(500).json({ error: cadetRes.error.message });
  if (!cadetRes.data || cadetRes.data.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const skillsRes = await supabase.from('cadet_skills').select('*').eq('cadet_no', cadetNo).limit(1);
  if (skillsRes.error) return res.status(500).json({ error: skillsRes.error.message });

  const skill = (skillsRes.data && skillsRes.data[0]) || null;
  res.json({
    message: skill ? 'Skills assessment loaded' : 'No skills assessment recorded yet',
    cadet: cadetRes.data[0],
    skills: skill,
  });
});

app.put('/api/admin/cadet-skills/:cadet_no', verifyAdmin, async (req, res) => {
  const cadetNo = req.params.cadet_no;

  const cadetRes = await supabase.from('cadets').select('id, name, cadet_no').eq('cadet_no', cadetNo).limit(1);
  if (cadetRes.error) return res.status(500).json({ error: cadetRes.error.message });
  if (!cadetRes.data || cadetRes.data.length === 0) return res.status(404).json({ error: 'Cadet not found' });

  const parsed = parseSkillPayload(req.body);
  if (parsed.invalid) {
    return res.status(400).json({ error: "Invalid value for '" + parsed.invalid + "'. All skill scores must be integers between 0 and 100." });
  }

  const payload = {
    cadet_no: cadetNo,
    ...parsed.scores,
    notes: req.body.notes !== undefined && typeof req.body.notes === 'string' ? req.body.notes : '',
    updated_at: new Date().toISOString(),
    updated_by: req.user.name,
  };

  const upsertRes = await supabase.from('cadet_skills').upsert(payload, { onConflict: 'cadet_no' });
  if (upsertRes.error) return res.status(500).json({ error: upsertRes.error.message });

  res.json({ message: 'Skills assessment saved', cadet_no: cadetNo, skills: payload });
});

// Read-only self access: a logged-in cadet may view their own skills; admins may view any cadet.
app.get('/api/cadets/:cadet_no/skills', async (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Authentication required' });

  const cadetNo = req.params.cadet_no;
  if (!req.user.is_admin && req.user.cadetNo !== cadetNo) {
    return res.status(403).json({ error: "Access to this cadet's skills is restricted" });
  }

  const skillsRes = await supabase.from('cadet_skills').select('*').eq('cadet_no', cadetNo).limit(1);
  if (skillsRes.error) return res.status(500).json({ error: skillsRes.error.message });

  res.json({
    message: 'Skills assessment loaded',
    cadet_no: cadetNo,
    skills: (skillsRes.data && skillsRes.data[0]) || null,
  });
});

// ---------- Exams ----------

const EXAM_CATALOG = [
  { code: 'drill', name: 'Drill Exam', parts: [] },
  { code: 'first_aid_service', name: 'First Aid & Service', parts: ['mcq', 'written'] },
  { code: 'fieldcraft_navigation', name: 'Fieldcraft & Navigation', parts: ['mcq', 'written'] },
];

function examCatalogEntry(code) {
  return EXAM_CATALOG.find(e => e.code === code) || null;
}

// Cadet self-access guard: a logged-in cadet JWT with a cadetNo.
function requireCadet(req, res) {
  if (!req.user || !req.user.cadetNo) {
    res.status(401).json({ error: 'Authentication required' });
    return null;
  }
  return req.user;
}

// Latest active paper for an exam part (or sends the error response).
async function fetchPaperForPart(examCode, part, res) {
  const paperRes = await supabase
    .from('exam_papers')
    .select('*')
    .eq('exam_code', examCode)
    .eq('part', part)
    .eq('is_active', true)
    .order('created_at', { ascending: false })
    .limit(1);
  if (paperRes.error) {
    res.status(500).json({ error: paperRes.error.message });
    return null;
  }
  if (!paperRes.data || paperRes.data.length === 0) {
    res.status(400).json({ error: 'No exam paper configured for this part yet.' });
    return null;
  }
  return paperRes.data[0];
}

// Shared validation for /preview and /start: the request belongs to the
// calling cadet, is approved, the part is valid, and an active paper exists.
async function validateExamRequestForAttempt(req, res) {
  const user = requireCadet(req, res);
  if (!user) return null;
  const requestId = (req.query && req.query.request_id) || (req.body && req.body.request_id);
  const part = req.query ? req.query.part : (req.body || {}).part;
  if (!requestId || !part) {
    res.status(400).json({ error: 'request_id and part are required.' });
    return null;
  }
  const reqRes = await supabase.from('exam_requests').select('*').eq('id', requestId).limit(1);
  if (reqRes.error) {
    res.status(500).json({ error: reqRes.error.message });
    return null;
  }
  const request = reqRes.data && reqRes.data[0];
  if (!request) {
    res.status(404).json({ error: 'Request not found.' });
    return null;
  }
  if (request.cadet_no !== user.cadetNo) {
    res.status(403).json({ error: 'This request does not belong to you.' });
    return null;
  }
  if (request.status !== 'approved') {
    res.status(400).json({ error: 'Exam is not approved yet.' });
    return null;
  }
  const catalogEntry = examCatalogEntry(request.exam_code);
  if (!catalogEntry || catalogEntry.parts.indexOf(part) === -1) {
    res.status(400).json({ error: 'Invalid part for this exam.' });
    return null;
  }
  const paper = await fetchPaperForPart(request.exam_code, part, res);
  if (!paper) return null;
  return { user, request, part, paper };
}

// Questions for a paper in display order. NEVER includes correct_option —
// that field is only ever served by admin routes below.
async function fetchCadetQuestions(paperId, res) {
  const qRes = await supabase
    .from('exam_questions')
    .select('id, question_text, options, order_index')
    .eq('paper_id', paperId)
    .order('order_index', { ascending: true });
  if (qRes.error) {
    res.status(500).json({ error: qRes.error.message });
    return null;
  }
  return qRes.data || [];
}

// === Cadet exam routes ===

app.get('/api/exams/my', async (req, res) => {
  const user = requireCadet(req, res);
  if (!user) return;

  const [reqRes, attRes] = await Promise.all([
    supabase
      .from('exam_requests')
      .select('id, exam_code, status, cadet_note, admin_message, requested_at, decided_at')
      .eq('cadet_no', user.cadetNo)
      .order('requested_at', { ascending: false }),
    supabase
      .from('exam_attempts')
      .select('id, request_id, exam_code, part, status, mcq_score, mcq_total, admin_review, auto_submit_reason, started_at, submitted_at')
      .eq('cadet_no', user.cadetNo),
  ]);
  if (reqRes.error) return res.status(500).json({ error: reqRes.error.message });
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });

  res.json({ catalog: EXAM_CATALOG, requests: reqRes.data || [], attempts: attRes.data || [] });
});

app.post('/api/exams/requests', async (req, res) => {
  const user = requireCadet(req, res);
  if (!user) return;

  const { exam_code: examCode, cadet_note: cadetNote } = req.body || {};
  const entry = examCatalogEntry(examCode);
  if (!entry) return res.status(400).json({ error: 'Unknown exam code.' });

  const existingRes = await supabase
    .from('exam_requests')
    .select('id, status')
    .eq('cadet_no', user.cadetNo)
    .eq('exam_code', examCode)
    .in('status', ['pending', 'approved'])
    .limit(1);
  if (existingRes.error) return res.status(500).json({ error: existingRes.error.message });
  if (existingRes.data && existingRes.data.length > 0) {
    return res.status(409).json({ error: 'You already have a pending or approved request for this exam.' });
  }

  const { data, error } = await supabase
    .from('exam_requests')
    .insert({
      cadet_no: user.cadetNo,
      cadet_name: user.name,
      exam_code: examCode,
      status: 'pending',
      cadet_note: cadetNote !== undefined ? String(cadetNote) : '',
    })
    .select()
    .single();
  if (error) return res.status(500).json({ error: error.message });

  res.json({ message: 'Exam request submitted', request: data });
});

app.get('/api/exams/attempts/preview', async (req, res) => {
  const ctx = await validateExamRequestForAttempt(req, res);
  if (!ctx) return;

  const countRes = await supabase
    .from('exam_questions')
    .select('id', { count: 'exact', head: true })
    .eq('paper_id', ctx.paper.id);
  if (countRes.error) return res.status(500).json({ error: countRes.error.message });

  const attRes = await supabase
    .from('exam_attempts')
    .select('status')
    .eq('request_id', req.query.request_id)
    .eq('part', req.query.part)
    .limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });

  res.json({
    paper_title: ctx.paper.title,
    time_limit_minutes: ctx.paper.time_limit_minutes,
    instructions: ctx.paper.instructions,
    question_count: countRes.count || 0,
    existing_status: attRes.data && attRes.data[0] ? attRes.data[0].status : null,
  });
});

app.post('/api/exams/attempts/start', async (req, res) => {
  const ctx = await validateExamRequestForAttempt(req, res);
  if (!ctx) return;
  const { user, request, part, paper } = ctx;

  const questions = await fetchCadetQuestions(paper.id, res);
  if (questions === null) return;

  const attRes = await supabase
    .from('exam_attempts')
    .select('*')
    .eq('request_id', req.body.request_id)
    .eq('part', part)
    .limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });

  const existing = attRes.data && attRes.data[0];
  if (existing) {
    if (existing.status !== 'in_progress') {
      return res.status(409).json({ error: 'This exam has already been submitted.' });
    }
    const elapsed = Math.floor((Date.now() - new Date(existing.started_at).getTime()) / 1000);
    return res.json({
      attempt_id: existing.id,
      exam_code: existing.exam_code,
      part: existing.part,
      paper_title: paper.title,
      time_limit_seconds: existing.time_limit_seconds,
      started_at: existing.started_at,
      time_left: Math.max(0, Number(existing.time_limit_seconds || 0) - elapsed),
      server_time: new Date().toISOString(),
      questions,
    });
  }

  const nowIso = new Date().toISOString();
  const timeLimitSeconds = Number(paper.time_limit_minutes) * 60;
  const { data: created, error: insertErr } = await supabase
    .from('exam_attempts')
    .insert({
      request_id: request.id,
      cadet_no: user.cadetNo,
      exam_code: request.exam_code,
      part,
      paper_id: paper.id,
      status: 'in_progress',
      time_limit_seconds: timeLimitSeconds,
      started_at: nowIso,
    })
    .select()
    .single();
  if (insertErr) return res.status(500).json({ error: insertErr.message });

  res.json({
    attempt_id: created.id,
    exam_code: request.exam_code,
    part,
    paper_title: paper.title,
    time_limit_seconds: timeLimitSeconds,
    started_at: created.started_at,
    time_left: timeLimitSeconds,
    server_time: nowIso,
    questions,
  });
});

app.get('/api/exams/attempts/:id', async (req, res) => {
  const user = requireCadet(req, res);
  if (!user) return;

  const attRes = await supabase.from('exam_attempts').select('*').eq('id', req.params.id).limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });
  const attempt = attRes.data && attRes.data[0];
  if (!attempt) return res.status(404).json({ error: 'Attempt not found.' });
  if (attempt.cadet_no !== user.cadetNo) {
    return res.status(403).json({ error: 'This attempt does not belong to you.' });
  }

  const questions = await fetchCadetQuestions(attempt.paper_id, res);
  if (questions === null) return;

  if (attempt.status === 'in_progress') {
    const elapsed = Math.floor((Date.now() - new Date(attempt.started_at).getTime()) / 1000);
    return res.json({
      attempt: {
        id: attempt.id,
        exam_code: attempt.exam_code,
        part: attempt.part,
        status: attempt.status,
        time_limit_seconds: attempt.time_limit_seconds,
        started_at: attempt.started_at,
      },
      time_left: Math.max(0, Number(attempt.time_limit_seconds || 0) - elapsed),
      server_time: new Date().toISOString(),
      questions,
    });
  }

  res.json({
    attempt: {
      id: attempt.id,
      exam_code: attempt.exam_code,
      part: attempt.part,
      status: attempt.status,
      mcq_score: attempt.mcq_score,
      mcq_total: attempt.mcq_total,
      admin_review: attempt.admin_review,
      auto_submit_reason: attempt.auto_submit_reason,
      submitted_at: attempt.submitted_at,
    },
    questions,
  });
});

app.post('/api/exams/attempts/:id/submit', async (req, res) => {
  const user = requireCadet(req, res);
  if (!user) return;

  const { answers, auto_submit_reason: autoReason } = req.body || {};
  if (!answers || typeof answers !== 'object' || Array.isArray(answers)) {
    return res.status(400).json({ error: 'answers object is required.' });
  }

  const attRes = await supabase.from('exam_attempts').select('*').eq('id', req.params.id).limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });
  const attempt = attRes.data && attRes.data[0];
  if (!attempt) return res.status(404).json({ error: 'Attempt not found.' });
  if (attempt.cadet_no !== user.cadetNo) {
    return res.status(403).json({ error: 'This attempt does not belong to you.' });
  }
  if (attempt.status !== 'in_progress') {
    return res.status(409).json({ error: 'Already submitted' });
  }

  const nowIso = new Date().toISOString();
  const elapsed = Math.floor((Date.now() - new Date(attempt.started_at).getTime()) / 1000);
  let finalStatus;
  let reason = null;
  if (autoReason) {
    finalStatus = 'auto_submitted';
    reason = String(autoReason);
  } else if (elapsed > Number(attempt.time_limit_seconds || 0) + 15) {
    finalStatus = 'auto_submitted';
    reason = 'time_expired';
  } else {
    finalStatus = 'submitted';
  }

  const updatePayload = {
    answers,
    status: finalStatus,
    submitted_at: nowIso,
    auto_submit_reason: reason,
  };

  if (attempt.part === 'mcq') {
    const qRes = await supabase
      .from('exam_questions')
      .select('id, correct_option')
      .eq('paper_id', attempt.paper_id);
    if (qRes.error) return res.status(500).json({ error: qRes.error.message });
    let score = 0;
    (qRes.data || []).forEach(q => {
      if (q.correct_option === null || q.correct_option === undefined) return;
      if (Number(answers[q.id]) === Number(q.correct_option)) score += 1;
    });
    updatePayload.mcq_total = (qRes.data || []).length;
    updatePayload.mcq_score = score;
  }

  const { error } = await supabase.from('exam_attempts').update(updatePayload).eq('id', attempt.id);
  if (error) return res.status(500).json({ error: error.message });

  res.json({
    status: finalStatus,
    mcq_score: updatePayload.mcq_score !== undefined ? updatePayload.mcq_score : null,
    mcq_total: updatePayload.mcq_total !== undefined ? updatePayload.mcq_total : null,
    auto_submit_reason: reason,
  });
});

// === Admin exam routes ===

app.get('/api/admin/exams/requests', verifyAdmin, async (req, res) => {
  let query = supabase
    .from('exam_requests')
    .select('id, cadet_no, cadet_name, exam_code, status, cadet_note, admin_message, requested_at, decided_at, decided_by')
    .order('requested_at', { ascending: false });
  if (req.query.status) query = query.eq('status', req.query.status);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Exam requests loaded', requests: data || [] });
});

async function decideExamRequest(req, res, targetStatus) {
  const { admin_message: adminMessage } = req.body || {};
  const messageText = String(adminMessage || '').trim();
  if (!messageText) {
    return res.status(400).json({
      error: targetStatus === 'approved'
        ? 'admin_message (schedule/instructions) is required.'
        : 'admin_message (rejection reason) is required.',
    });
  }
  if (messageText.length > 1000) {
    return res.status(400).json({ error: 'admin_message must be 1000 characters or fewer.' });
  }
  const { data: found, error: findErr } = await supabase
    .from('exam_requests').select('id, status, decided_at').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Request not found.' });
  if (found[0].status !== 'pending') {
    return res.status(409).json({
      error: 'Request has already been ' + found[0].status + '. A pending request can only be decided once.',
      status: found[0].status,
      decided_at: found[0].decided_at,
    });
  }

  // status guard makes the decision atomic: only a still-pending row matches,
  // so two concurrent approvals/rejections cannot both succeed.
  const { data, error } = await supabase
    .from('exam_requests')
    .update({
      status: targetStatus,
      admin_message: messageText,
      decided_at: new Date().toISOString(),
      decided_by: req.user.name,
    })
    .eq('id', req.params.id)
    .eq('status', 'pending')
    .select()
    .single();
  if (error) {
    if (error.code === 'PGRST116') {
      return res.status(409).json({
        error: 'Request was already decided by another administrator. Refresh and try again.',
      });
    }
    return res.status(500).json({ error: error.message });
  }

  res.json({
    message: targetStatus === 'approved' ? 'Request approved' : 'Request rejected',
    request: data,
  });
}

app.post('/api/admin/exams/requests/:id/approve', verifyAdmin, (req, res) => decideExamRequest(req, res, 'approved'));
app.post('/api/admin/exams/requests/:id/reject', verifyAdmin, (req, res) => decideExamRequest(req, res, 'rejected'));

app.patch('/api/admin/exams/requests/:id', verifyAdmin, async (req, res) => {
  const { admin_message: adminMessage } = req.body || {};
  if (adminMessage === undefined) {
    return res.status(400).json({ error: 'admin_message is required.' });
  }
  const { data: found, error: findErr } = await supabase
    .from('exam_requests').select('id').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Request not found.' });

  const { data, error } = await supabase
    .from('exam_requests')
    .update({ admin_message: String(adminMessage) })
    .eq('id', req.params.id)
    .select()
    .single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Request updated', request: data });
});

app.get('/api/admin/exams/papers', verifyAdmin, async (req, res) => {
  let query = supabase.from('exam_papers').select('*');
  if (req.query.exam_code) query = query.eq('exam_code', req.query.exam_code);
  if (req.query.part) query = query.eq('part', req.query.part);
  const { data: papers, error } = await query.order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: error.message });

  const list = papers || [];
  const paperIds = list.map(p => p.id);
  if (paperIds.length > 0) {
    const qRes = await supabase
      .from('exam_questions')
      .select('id, paper_id')
      .in('paper_id', paperIds);
    const counts = {};
    (qRes.data || []).forEach(q => { counts[q.paper_id] = (counts[q.paper_id] || 0) + 1; });
    list.forEach(p => { p.question_count = counts[p.id] || 0; });
  } else {
    list.forEach(p => { p.question_count = 0; });
  }

  res.json({ message: 'Exam papers loaded', papers: list });
});

function validatePaperPayload(body, res) {
  const entry = examCatalogEntry(body.exam_code);
  if (!entry) return 'Unknown exam code.';
  if (body.exam_code === 'drill') {
    if (body.part !== null && body.part !== undefined && body.part !== '') {
      return 'Drill is a practical exam and has no online paper (part must be null).';
    }
  } else if (entry.parts.indexOf(body.part) === -1) {
    return 'Invalid part for this exam.';
  }
  const minutes = Number(body.time_limit_minutes);
  if (!body.title || !String(body.title).trim()) return 'title is required.';
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 240) {
    return 'time_limit_minutes must be an integer between 1 and 240.';
  }
  return null;
}

app.post('/api/admin/exams/papers', verifyAdmin, async (req, res) => {
  const body = req.body || {};
  const invalid = validatePaperPayload(body, res);
  if (invalid) return res.status(400).json({ error: invalid });

  const storePart = body.exam_code === 'drill' ? null : body.part;
  if (body.is_active) {
    let deactivate = supabase
      .from('exam_papers')
      .update({ is_active: false })
      .eq('exam_code', body.exam_code);
    if (storePart === null) deactivate = deactivate.is('part', null);
    else deactivate = deactivate.eq('part', storePart);
    await deactivate;
  }

  const { data, error } = await supabase
    .from('exam_papers')
    .insert({
      exam_code: body.exam_code,
      part: storePart,
      title: String(body.title).trim(),
      time_limit_minutes: Number(body.time_limit_minutes),
      instructions: body.instructions ? String(body.instructions) : '',
      is_active: Boolean(body.is_active),
    })
    .select()
    .single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Exam paper created', paper: data });
});

app.put('/api/admin/exams/papers/:id', verifyAdmin, async (req, res) => {
  const { data: found, error: findErr } = await supabase
    .from('exam_papers').select('*').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Exam paper not found.' });
  const paper = found[0];

  const body = req.body || {};
  const payload = {};
  if (body.title !== undefined) {
    if (!String(body.title).trim()) return res.status(400).json({ error: 'title cannot be empty.' });
    payload.title = String(body.title).trim();
  }
  if (body.time_limit_minutes !== undefined) {
    const minutes = Number(body.time_limit_minutes);
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 240) {
      return res.status(400).json({ error: 'time_limit_minutes must be an integer between 1 and 240.' });
    }
    payload.time_limit_minutes = minutes;
  }
  if (body.instructions !== undefined) payload.instructions = String(body.instructions);
  if (body.is_active !== undefined) {
    payload.is_active = Boolean(body.is_active);
    if (payload.is_active) {
      let deactivate = supabase
        .from('exam_papers')
        .update({ is_active: false })
        .eq('exam_code', paper.exam_code)
        .neq('id', paper.id);
      if (paper.part === null || paper.part === undefined) deactivate = deactivate.is('part', null);
      else deactivate = deactivate.eq('part', paper.part);
      await deactivate;
    }
  }

  const { data, error } = await supabase
    .from('exam_papers').update(payload).eq('id', paper.id).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Exam paper updated', paper: data });
});

app.delete('/api/admin/exams/papers/:id', verifyAdmin, async (req, res) => {
  const { data: found, error: findErr } = await supabase
    .from('exam_papers').select('id').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Exam paper not found.' });

  const { error } = await supabase.from('exam_papers').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Exam paper deleted' });
});

app.get('/api/admin/exams/papers/:id/questions', verifyAdmin, async (req, res) => {
  const { data: found, error: findErr } = await supabase
    .from('exam_papers').select('*').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Exam paper not found.' });

  const { data, error } = await supabase
    .from('exam_questions')
    .select('*')
    .eq('paper_id', req.params.id)
    .order('order_index', { ascending: true });
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Questions loaded', paper: found[0], questions: data || [] });
});

function validateMcqOptions(options, correctOption, res, prefix) {
  if (!Array.isArray(options) || options.length < 2) {
    res.status(400).json({ error: 'MCQ questions need an options array with at least 2 entries.' });
    return false;
  }
  const idx = Number(correctOption);
  if (correctOption === null || correctOption === undefined || !Number.isInteger(idx) || idx < 0 || idx >= options.length) {
    res.status(400).json({ error: 'correct_option must be an integer index within options (0-' + (options.length - 1) + ').' });
    return false;
  }
  void prefix;
  return true;
}

app.post('/api/admin/exams/papers/:id/questions', verifyAdmin, async (req, res) => {
  const { data: found, error: findErr } = await supabase
    .from('exam_papers').select('*').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  const paper = found && found[0];
  if (!paper) return res.status(404).json({ error: 'Exam paper not found.' });

  const { question_text: questionText, options, correct_option: correctOption, order_index: orderIndex } = req.body || {};
  if (!questionText || !String(questionText).trim()) {
    return res.status(400).json({ error: 'question_text is required.' });
  }

  const payload = {
    paper_id: paper.id,
    question_text: String(questionText).trim(),
  };

  if (paper.part === 'mcq') {
    if (!validateMcqOptions(options, correctOption, res)) return;
    payload.options = options.map(String);
    payload.correct_option = Number(correctOption);
  } else {
    payload.options = null;
    payload.correct_option = null;
  }

  if (orderIndex === undefined || orderIndex === null || orderIndex === '') {
    const countRes = await supabase
      .from('exam_questions')
      .select('id', { count: 'exact', head: true })
      .eq('paper_id', paper.id);
    payload.order_index = countRes.count || 0;
  } else {
    payload.order_index = Number(orderIndex);
  }

  const { data, error } = await supabase.from('exam_questions').insert(payload).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Question added', question: data });
});

app.put('/api/admin/exams/questions/:id', verifyAdmin, async (req, res) => {
  const { data: qFound, error: qErr } = await supabase
    .from('exam_questions').select('*').eq('id', req.params.id).limit(1);
  if (qErr) return res.status(500).json({ error: qErr.message });
  const question = qFound && qFound[0];
  if (!question) return res.status(404).json({ error: 'Question not found.' });

  const paperRes = await supabase.from('exam_papers').select('*').eq('id', question.paper_id).limit(1);
  const paper = paperRes.data && paperRes.data[0];

  const body = req.body || {};
  const payload = {};
  if (body.question_text !== undefined) {
    if (!String(body.question_text).trim()) return res.status(400).json({ error: 'question_text cannot be empty.' });
    payload.question_text = String(body.question_text).trim();
  }
  if (body.order_index !== undefined) payload.order_index = Number(body.order_index);
  if (body.options !== undefined || body.correct_option !== undefined) {
    if (paper && paper.part === 'mcq') {
      const opts = body.options !== undefined ? body.options : question.options;
      const correct = body.correct_option !== undefined ? body.correct_option : question.correct_option;
      if (!validateMcqOptions(opts, correct, res)) return;
      payload.options = opts.map(String);
      payload.correct_option = Number(correct);
    } else if (paper) {
      payload.options = null;
      payload.correct_option = null;
    }
  }

  const { data, error } = await supabase
    .from('exam_questions').update(payload).eq('id', question.id).select().single();
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Question updated', question: data });
});

app.delete('/api/admin/exams/questions/:id', verifyAdmin, async (req, res) => {
  const { data: found, error: findErr } = await supabase
    .from('exam_questions').select('id').eq('id', req.params.id).limit(1);
  if (findErr) return res.status(500).json({ error: findErr.message });
  if (!found || found.length === 0) return res.status(404).json({ error: 'Question not found.' });

  const { error } = await supabase.from('exam_questions').delete().eq('id', req.params.id);
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Question deleted' });
});

app.get('/api/admin/exams/attempts', verifyAdmin, async (req, res) => {
  let query = supabase
    .from('exam_attempts')
    .select('id, request_id, cadet_no, exam_code, part, status, mcq_score, mcq_total, auto_submit_reason, started_at, submitted_at, admin_review')
    .order('started_at', { ascending: false });
  if (req.query.exam_code) query = query.eq('exam_code', req.query.exam_code);
  if (req.query.status) query = query.eq('status', req.query.status);
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Exam attempts loaded', attempts: data || [] });
});

app.get('/api/admin/exams/attempts/:id', verifyAdmin, async (req, res) => {
  const attRes = await supabase.from('exam_attempts').select('*').eq('id', req.params.id).limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });
  const attempt = attRes.data && attRes.data[0];
  if (!attempt) return res.status(404).json({ error: 'Attempt not found.' });

  const paperRes = await supabase.from('exam_papers').select('*').eq('id', attempt.paper_id).limit(1);
  if (paperRes.error) return res.status(500).json({ error: paperRes.error.message });
  const paper = paperRes.data && paperRes.data[0];

  const qRes = await supabase
    .from('exam_questions')
    .select('*')
    .eq('paper_id', attempt.paper_id)
    .order('order_index', { ascending: true });
  if (qRes.error) return res.status(500).json({ error: qRes.error.message });

  const answers = attempt.answers && typeof attempt.answers === 'object' ? attempt.answers : {};
  const graded = (qRes.data || []).map(q => {
    const answer = answers[q.id];
    const isMcq = q.options && Array.isArray(q.options) && q.options.length > 0;
    let isCorrect = null;
    if (isMcq && paper && paper.part === 'mcq') {
      isCorrect = answer !== undefined && answer !== null && answer !== '' &&
        q.correct_option !== null && q.correct_option !== undefined &&
        Number(answer) === Number(q.correct_option);
    }
    return Object.assign({}, q, { answer, is_correct: isCorrect, type: isMcq ? 'mcq' : 'written' });
  });

  let cadet = null;
  if (attempt.cadet_no) {
    const cadRes = await supabase
      .from('cadets')
      .select('name, cadet_no')
      .eq('cadet_no', attempt.cadet_no)
      .limit(1);
    if (!cadRes.error && cadRes.data && cadRes.data.length > 0) cadet = cadRes.data[0];
  }

  res.json({
    message: 'Exam attempt loaded',
    attempt: Object.assign({}, attempt),
    paper,
    questions: graded,
    cadet,
  });
});

app.post('/api/admin/exams/attempts/:id/review', verifyAdmin, async (req, res) => {
  const { admin_review: adminReview } = req.body || {};
  if (!adminReview || !String(adminReview).trim()) {
    return res.status(400).json({ error: 'admin_review is required.' });
  }
  const attRes = await supabase.from('exam_attempts').select('*').eq('id', req.params.id).limit(1);
  if (attRes.error) return res.status(500).json({ error: attRes.error.message });
  const attempt = attRes.data && attRes.data[0];
  if (!attempt) return res.status(404).json({ error: 'Attempt not found.' });

  const { data, error } = await supabase
    .from('exam_attempts')
    .update({
      status: 'graded',
      admin_review: String(adminReview),
      reviewed_at: new Date().toISOString(),
      reviewed_by: req.user.name,
    })
    .eq('id', attempt.id)
    .select();
  if (error) return res.status(500).json({ error: error.message });
  const updated = data && data[0];

  res.json({
    message: 'Review saved',
    attempt: updated ? {
      id: updated.id,
      exam_code: updated.exam_code,
      part: updated.part,
      status: updated.status,
      mcq_score: updated.mcq_score,
      mcq_total: updated.mcq_total,
      admin_review: updated.admin_review,
      submitted_at: updated.submitted_at,
    } : { id: attempt.id, status: 'graded' },
  });
});

// ---------- Boot ----------

// JSON error handler so upload/multer errors return readable JSON instead of HTML
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  console.error('Request error:', err.message);
  if (err.name === 'MulterError') {
    return res.status(400).json({ error: 'File upload error: ' + err.message });
  }
  if (err.message === 'Only image files are allowed!') {
    return res.status(400).json({ error: 'Only image files are allowed!' });
  }
  res.status(500).json({ error: err.message || 'Internal server error' });
});

seedDefaultUsers().catch(err => console.error('Seed failed:', err.message));

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}

module.exports = app;