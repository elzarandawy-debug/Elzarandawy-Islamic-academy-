/*
 * Elzarandawy Islamic Academy - website server (Netlify Function, stores data in Netlify Blobs).
 * Students sign up with Firebase Authentication (email + password); this function verifies their Firebase ID token.
 * The admin signs in with email + password here.
 * First admin: elzarandawy@gmail.com / Alishehu@723  (set the ADMIN_PASSWORD variable in Netlify to choose your own).
 */
import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

var SESSION_DAYS = 14;
var nowIso = function () { return new Date().toISOString(); };
var TOKEN_OUT = undefined;
var SECRET = '';
var BACKUP_NOW = false;

var FB_PROJECT = process.env.FIREBASE_PROJECT_ID || 'elzarandawy-academy-d02a8';
var fbCerts = { keys: null, at: 0, ttl: 0, forced: 0 };
async function fbKeys_(force) {
  if (!force && fbCerts.keys && Date.now() - fbCerts.at < fbCerts.ttl) return fbCerts.keys;
  if (force && Date.now() - fbCerts.forced < 60000) return fbCerts.keys || {};
  if (force) fbCerts.forced = Date.now();
  var r = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com');
  if (!r.ok) throw new Error('Could not load Firebase keys (' + r.status + ')');
  var m = /max-age=(\d+)/.exec(r.headers.get('cache-control') || '');
  fbCerts = { keys: await r.json(), at: Date.now(), ttl: Math.max(60, m ? Number(m[1]) : 3600) * 1000, forced: fbCerts.forced };
  return fbCerts.keys;
}
async function verifyFirebase_(tok) {
  try {
    var a = String(tok).split('.'); if (a.length !== 3) return null;
    var head = JSON.parse(Buffer.from(a[0], 'base64url').toString('utf8')), pay = JSON.parse(Buffer.from(a[1], 'base64url').toString('utf8'));
    if (head.alg !== 'RS256' || !head.kid) return null;
    var keys = await fbKeys_(false); if (!keys || !keys[head.kid]) keys = await fbKeys_(true); var cert = keys && keys[head.kid]; if (!cert) return null;
    var v = crypto.createVerify('RSA-SHA256'); v.update(a[0] + '.' + a[1]); if (!v.verify(cert, Buffer.from(a[2], 'base64url'))) return null;
    var n = Math.floor(Date.now() / 1000);
    if (pay.aud !== FB_PROJECT || pay.iss !== 'https://securetoken.google.com/' + FB_PROJECT || !pay.sub || typeof pay.exp !== 'number' || pay.exp < n - 30 || pay.iat > n + 300) return null;
    return pay;
  } catch (e) { console.error('firebase token check failed:', e && e.message); return null; }
}

function hashPw(pw) { var salt = crypto.randomBytes(16).toString('hex'); return 'n$' + salt + '$' + crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex'); }
function checkPw(pw, st) { try { var p = String(st).split('$'); var h = crypto.scryptSync(pw, p[1], 32, { N: 16384, r: 8, p: 1 }); var w = Buffer.from(p[2], 'hex'); return w.length === h.length && crypto.timingSafeEqual(w, h); } catch (e) { return false; } }
function signToken_(payload) { var body = Buffer.from(JSON.stringify(payload)).toString('base64url'); return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url'); }
function readToken_(t) {
  if (!t || typeof t !== 'string') return null; var a = t.split('.'); if (a.length !== 2) return null;
  var want = crypto.createHmac('sha256', SECRET).update(a[0]).digest('base64url'); var x = Buffer.from(a[1]), y = Buffer.from(want);
  if (x.length !== y.length || !crypto.timingSafeEqual(x, y)) return null;
  try { var p = JSON.parse(Buffer.from(a[0], 'base64url').toString('utf8')); if (!p.exp || p.exp < Date.now() / 1000) return null; return p; } catch (e) { return null; }
}

  class HttpError extends Error { constructor(status, msg, extra) { super(msg); this.status = status; this.extra = extra || {}; } }
  const bad = (m, extra) => new HttpError(400, m, extra);
  const U = {
    now: nowIso, pad: (n, w = 6) => String(n).padStart(w, '0'),
    str(v, { max = 500, min = 0, name = 'Field', required = false } = {}) {
      if (v === undefined || v === null) v = ''; v = String(v).trim();
      if (required && !v) throw bad(`${name} is required`);
      if (v && v.length < min) throw bad(`${name} must be at least ${min} characters`);
      if (v.length > max) throw bad(`${name} is too long (max ${max} characters)`);
      return v;
    },
    num(v, { min = -Infinity, max = Infinity, name = 'Number', def } = {}) {
      if (v === undefined || v === null || v === '') { if (def !== undefined) return def; throw bad(`${name} is required`); }
      const n = Number(v); if (!Number.isFinite(n)) throw bad(`${name} must be a number`);
      if (n < min || n > max) throw bad(`${name} must be between ${min} and ${max}`); return n;
    },
    int(v, o = {}) { return Math.trunc(U.num(v, o)); },
    bool: (v) => v === true || v === 1 || v === '1' || v === 'true' || v === 'on',
    url(v, { name = 'URL', required = false, max = 1000 } = {}) {
      v = U.str(v, { max, name, required }); if (!v) return '';
      let u; try { u = new URL(v); } catch (_) { throw bad(`${name} is not a valid link`); }
      if (u.protocol !== 'https:' && u.protocol !== 'http:') throw bad(`${name} must start with http:// or https://`);
      return u.toString();
    },
    email(v) { v = U.str(v, { max: 200, name: 'Email', required: true }).toLowerCase(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) throw bad('Please enter a valid email address'); return v; },
    oneOf(v, list, name = 'Value') { if (!list.includes(v)) throw bad(`${name} must be one of: ${list.join(', ')}`); return v; },
    publicUser: (u) => u && ({ id: u.id, email: u.email, fullName: u.full_name, regNumber: u.reg_number, role: u.role, status: u.status, phone: u.phone, country: u.country, language: u.language, createdAt: u.created_at, fullNameAr: u.name_ar || '', emailVerified: !!u.email_verified, firebase: !!u.fb_uid, staffRole: u.staff_role || '', perms: (u.role === 'ADMIN' || u.role === 'SUPER_ADMIN') ? permsOf_(u) : [] }),
    finalPrice: (c) => (c.type === 'PAID' ? Math.max(0, Math.round(c.price * (1 - (c.discount_pct || 0) / 100) * 100) / 100) : 0),
    gradeLabel: (p) => (p === null || p === undefined ? null : p >= 85 ? 'Distinction' : p >= 70 ? 'Merit' : 'Pass'),
  };
  const CURRENCIES = ['NGN', 'USD', 'GHS', 'GBP', 'EUR', 'SAR', 'AED'];

  // ---------- storage (Netlify Blobs) ----------
  var TABLES = ['users', 'courses', 'modules', 'lessons', 'enrollments', 'progress', 'exams', 'questions', 'attempts', 'payments', 'donations', 'certificates', 'messages', 'departments', 'programmes', 'overrides', 'applications', 'notifications', 'audit', 'testimonials', 'transcripts', 'news', 'assignments', 'submissions', 'graduations'];
  var db = null, loadedSig = '', pendingFiles = [], preloaded = {};
  var D0 = function () { var d = { seq: {}, counters: {}, settings: {} }; TABLES.forEach(function (t) { d[t] = []; d.seq[t] = 0; }); return d; };
  const store = () => getStore({ name: 'academy', consistency: 'strong' });
  async function ensureSecret() {
    if (SECRET) return; if (process.env.SECRET) { SECRET = process.env.SECRET; return; }
    var st = store(), s = await st.get('secret'); if (!s) { s = crypto.randomBytes(32).toString('hex'); await st.set('secret', s); } SECRET = s;
  }
  async function loadDb() {
    var raw = await store().get('db', { type: 'json' }); pendingFiles = []; preloaded = {};
    if (raw) { db = raw; TABLES.forEach(function (t) { db[t] = db[t] || []; db.seq[t] = db.seq[t] || 0; }); loadedSig = JSON.stringify(db); seedAcademy_(); }
    else { db = D0(); seed(); seedAcademy_(); await store().setJSON('db', db); loadedSig = JSON.stringify(db); }
  }
  async function saveDb() {
    for (const f of pendingFiles) await store().set((f.pub ? 'pub/' : 'priv/') + f.id, f.bytes, { metadata: { mime: f.mime } });
    pendingFiles = []; var sig = JSON.stringify(db); if (sig === loadedSig) return;
    await store().setJSON('db', db); loadedSig = sig;
  }
  const ins = (t, row) => { row.id = ++db.seq[t]; db[t].push(row); return row; };
  const find = (t, fn) => db[t].find(fn);
  const filt = (t, fn) => db[t].filter(fn);
  const rm = (t, fn) => { const before = db[t].length; db[t] = db[t].filter((r) => !fn(r)); return before - db[t].length; };
  const next = (name) => { db.counters[name] = (db.counters[name] || 0) + 1; return db.counters[name]; };
  const cp = (o) => JSON.parse(JSON.stringify(o));

  // ---------- files ----------
  function storeFile_(file, pub) {
    var m = /^data:([^;,]+);base64,(.*)$/.exec(file.dataUrl || ''); if (!m) throw bad('Invalid file');
    var mime = m[1]; if (!/^image\/(png|jpe?g|webp|gif)$/.test(mime) && !(mime === 'application/pdf' && !pub)) throw bad(pub ? 'Only images (PNG, JPG, WEBP, GIF) are allowed' : 'Only images (PNG, JPG, WEBP, GIF) or PDF files are allowed');
    var bytes = Buffer.from(m[2], 'base64'); if (bytes.length > 2000000) throw new HttpError(413, 'File too large (max 1.5MB).');
    var id = crypto.randomBytes(12).toString('hex'); pendingFiles.push({ id, bytes, mime, pub }); return id;
  }
  var MEDIA_MIME = /^(audio\/(webm|ogg|mpeg|mp3|mp4|x-m4a|m4a|aac|wav|x-wav)|image\/(png|jpe?g|webp|gif)|application\/(pdf|msword|vnd\.ms-powerpoint|vnd\.ms-excel|vnd\.openxmlformats-officedocument\.(wordprocessingml\.document|presentationml\.presentation|spreadsheetml\.sheet))|text\/plain)$/;
  function storeMedia_(file) {
    var m = /^data:([^;,]+)(?:;[^;,]+)*;base64,(.*)$/.exec(file.dataUrl || ''); if (!m) throw bad('Invalid file');
    var mime = m[1].toLowerCase(); if (!MEDIA_MIME.test(mime)) throw bad('This file type is not allowed. Use audio (mp3, m4a, ogg, webm, wav), PDF, Word, PowerPoint, Excel, text or an image.');
    var bytes = Buffer.from(m[2], 'base64'); if (bytes.length > 3800000) throw new HttpError(413, 'File too large (max 3.8 MB). For longer audio or video, upload it to YouTube / Google Drive and paste the link.');
    var id = crypto.randomBytes(12).toString('hex'); pendingFiles.push({ id, bytes, mime, pub: true }); return { id: id, mime: mime, size: bytes.length };
  }
  const pubUrl_ = (id) => '/api/file/' + id;
  function readFile_(id) { var f = preloaded[id]; if (!f) throw new HttpError(404, 'File missing'); return 'data:' + f.mime + ';base64,' + f.bytes.toString('base64'); }

  function delLesson(id) { rm('progress', (p) => p.lesson_id === id); rm('lessons', (l) => l.id === id); }
  function delExam(id) { rm('questions', (q) => q.exam_id === id); rm('attempts', (a) => a.exam_id === id); rm('exams', (e) => e.id === id); }
  function delModule(id) { filt('lessons', (l) => l.module_id === id).forEach((l) => delLesson(l.id)); db.exams.forEach((e) => { if (e.module_id === id) e.module_id = null; }); rm('modules', (m) => m.id === id); }
  function delCourse(id) {
    filt('modules', (m) => m.course_id === id).forEach((m) => delModule(m.id));
    filt('exams', (e) => e.course_id === id).forEach((e) => delExam(e.id));
    rm('enrollments', (e) => e.course_id === id); rm('payments', (p) => p.course_id === id); rm('certificates', (c) => c.course_id === id); rm('courses', (c) => c.id === id);
  }
  function delUser(id) {
    rm('enrollments', (e) => e.user_id === id); rm('progress', (e) => e.user_id === id); rm('attempts', (e) => e.user_id === id);
    rm('payments', (e) => e.user_id === id); rm('certificates', (e) => e.user_id === id); rm('users', (u) => u.id === id);
  }

  // ---------- settings ----------
  const DEFAULT_SETTINGS = {
    siteName: 'Elzarandawy Islamic Academy', siteNameAr: 'أكاديمية الظرنداي الإسلامية',
    tagline: 'Seeking knowledge, illuminating minds', taglineAr: 'الحث عن العلم، وإضاءة العقول',
    logo: '/img/logo.png', seal: '/img/seal.png', signature: '', founderPhoto: '/img/founder.jpg',
    founderName: 'Shaykh Ali Shehu Zaranda', founderTitle: 'Founder & Director, Elzarandawy Islamic Academy',
    founderBio: 'Shaykh Ali Shehu Zaranda is the founder of Elzarandawy Islamic Academy, established to make authentic Islamic knowledge, Quranic studies and the Arabic language accessible to sincere students everywhere, in a structured and affordable way.',
    email: 'elzarandawy@gmail.com', phone: '+2349135610001', whatsapp: '2349135610001',
    social: { facebook: 'https://www.facebook.com/profile.php?id=61572532125321', youtube: '', telegram: '', tiktok: 'https://www.tiktok.com/@elzarandawy' },
    announcement: 'Welcome! Register free, join a course and start learning today.',
    maintenance: { on: false, message: 'The academy is temporarily undergoing scheduled upgrades. Please check back shortly.' },
    defaultVideoUrl: 'https://www.facebook.com/share/v/19fxULSncQ/', defaultCurrency: 'NGN',
    bank: { provider: 'OPay', accountNumber: '09135610001', accountName: 'ELZARANDAWY ACADEMY', international: 'International students: contact elzarandawy@gmail.com or WhatsApp +2349135610001 for payment options.' },
    donation: { title: 'Support the Academy', message: 'Your sadaqah supports free courses, scholarships for needy students and the running costs of the academy. May Allah reward you abundantly.', presets: [1000, 2000, 5000, 10000, 20000, 50000] },
    cert: { signatoryName: 'Shaykh Ali Shehu Zaranda', signatoryTitle: 'Founder & Director', language: 'English', extraLogos: [], autoIssue: false },
    registrationFee: 0, registrationCurrency: 'NGN', certFee: 0, certCurrency: 'NGN', admissionAutoApprove: true, certRequireApproval: false,
    categories: ['Arabic Language', 'Quran & Tajweed', 'Islamic Studies', 'Hadith Studies', 'Fiqh', 'Aqeedah'],
  };
  const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
  function getSettings() {
    const out = cp(DEFAULT_SETTINGS);
    for (const [k, v] of Object.entries(db.settings)) { if (isObj(v) && isObj(out[k])) out[k] = { ...out[k], ...v }; else out[k] = v; }
    return out;
  }
  const setSetting = (k, v) => { db.settings[k] = v; };
  const DEFAULT_IMG = { logo: DEFAULT_SETTINGS.logo, seal: DEFAULT_SETTINGS.seal, signature: '', founderPhoto: DEFAULT_SETTINGS.founderPhoto };
  function publicSettings(s) {
    return {
      siteName: s.siteName, siteNameAr: s.siteNameAr, tagline: s.tagline, taglineAr: s.taglineAr, logo: s.logo, seal: s.seal, signature: s.signature,
      founder: { name: s.founderName, title: s.founderTitle, bio: s.founderBio, photo: s.founderPhoto }, seo: { verify: s.seoVerify || '', adsense: s.adsensePub || '' }, story: s.story || '', fees: { registration: Number(s.registrationFee) || 0, registrationCurrency: s.registrationCurrency || 'NGN', cert: Number(s.certFee) || 0, certCurrency: s.certCurrency || 'NGN' }, pages: { mission: s.mission || '', vision: s.vision || '', scholarshipInfo: s.scholarshipInfo || '', admissionInfo: s.admissionInfo || '', faqText: s.faqText || '' }, teachers: Array.isArray(s.teachers) ? s.teachers : [],
      email: s.email, phone: s.phone, whatsapp: s.whatsapp, social: s.social, announcement: s.announcement, maintenance: s.maintenance,
      defaultVideoUrl: s.defaultVideoUrl, defaultCurrency: s.defaultCurrency, bank: s.bank, donation: s.donation, categories: s.categories,
      cert: { signatoryName: s.cert.signatoryName, signatoryTitle: s.cert.signatoryTitle, signatoryTitleAr: s.cert.signatoryTitleAr || '', tagline: s.cert.tagline || '', stampText: s.cert.stampText || '', partners: s.cert.partners || [], language: s.cert.language, extraLogos: s.cert.extraLogos },
    };
  }

  // ---------- academic structure: departments, programmes, levels ----------
  const DEPT_STATUS = ['PROPOSED', 'ACTIVE', 'INACTIVE', 'ARCHIVED'];
  const PROPOSED_DEPTS = [['Arabic Language Studies', 'دراسات اللغة العربية'], ['Islamic Studies', 'الدراسات الإسلامية'], ["Qur'an Studies", 'علوم القرآن'], ['Hadith Studies', 'علوم الحديث'], ['Fiqh and Islamic Jurisprudence', 'الفقه الإسلامي'], ['Islamic History and Civilization', 'التاريخ والحضارة الإسلامية'], ['Arabic Language and Literature', 'اللغة العربية وآدابها']];
  function seedAcademy_() { if (db.departments.length) return; PROPOSED_DEPTS.forEach(function (d, i) { ins('departments', { name: d[0], name_ar: d[1], description: '', status: 'PROPOSED', is_public: 0, accepting: 0, position: i, created_at: nowIso() }); }); }
  const levelOf_ = (co) => Number(co.level) || 0;
  function prereqOf_(co) {
    if (!co.programme_id) return null; if (co.prerequisite_id === 0) return null;
    if (co.prerequisite_id) return find('courses', (x) => x.id === co.prerequisite_id) || null;
    return filt('courses', (x) => x.programme_id === co.programme_id && x.published && x.id !== co.id && levelOf_(x) < levelOf_(co)).sort((a, b) => levelOf_(b) - levelOf_(a))[0] || null;
  }
  function courseCompleted_(uid, cid) {
    if (find('overrides', (o) => o.user_id === uid && o.course_id === cid && o.kind === 'COMPLETE')) return true;
    const ex = new Set(filt('exams', (e) => e.course_id === cid).map((e) => e.id));
    return !!find('attempts', (a) => a.user_id === uid && ex.has(a.exam_id) && a.passed === 1);
  }
  function lockInfo_(u, co) {
    if (!u || isStaff(u)) return null; const p = prereqOf_(co); if (!p) return null;
    if (find('overrides', (o) => o.user_id === u.id && o.course_id === co.id && o.kind === 'UNLOCK')) return null;
    return courseCompleted_(u.id, p.id) ? null : { id: p.id, title: p.title };
  }
  const needUnlocked_ = (u, co) => { const lk = lockInfo_(u, co); if (lk) throw new HttpError(403, 'This course is locked. Pass the exam of "' + lk.title + '" first.', { locked: true, requires: lk }); };
  const deptPublic_ = (d) => d.status === 'ACTIVE' && d.is_public;
  const progCard_ = (g) => ({ id: g.id, departmentId: g.department_id, code: g.code, name: g.name, nameAr: g.name_ar || '', description: g.description, accepting: !!g.accepting, courses: filt('courses', (c) => c.programme_id === g.id && c.published).length });
  function academyPublic_() {
    return filt('departments', deptPublic_).sort((a, b) => a.position - b.position).map((d) => ({ id: d.id, name: d.name, nameAr: d.name_ar || '', description: d.description, accepting: !!d.accepting, programmes: filt('programmes', (g) => g.department_id === d.id && g.active).sort((a, b) => a.position - b.position).map(progCard_) }));
  }
  function programmeProgress_(u, g) {
    const cs = filt('courses', (c) => c.programme_id === g.id && c.published).sort((a, b) => levelOf_(a) - levelOf_(b) || a.id - b.id);
    const levels = cs.map((c) => { const done = courseCompleted_(u.id, c.id), lk = lockInfo_(u, c), enr = isEnrolled(u.id, c.id); return { courseId: c.id, code: c.code || '', title: c.title, level: levelOf_(c), levelName: c.level_name || '', type: c.type, status: done ? 'COMPLETED' : lk ? 'LOCKED' : enr ? 'IN_PROGRESS' : 'AVAILABLE', requires: lk ? lk.title : null }; });
    const doneN = levels.filter((l) => l.status === 'COMPLETED').length;
    return { ...progCard_(g), departmentName: (find('departments', (d) => d.id === g.department_id) || {}).name || '', levels, percent: levels.length ? Math.round((doneN / levels.length) * 100) : 0 };
  }

  // ---------- seed ----------
  function seed() {
    ins('users', { email: 'elzarandawy@gmail.com', password_hash: hashPw(process.env.ADMIN_PASSWORD || 'Alishehu@723'), full_name: 'Shaykh Ali Shehu Zaranda', reg_number: null, role: 'SUPER_ADMIN', status: 'APPROVED', phone: '+2349135610001', country: 'Nigeria', language: 'English', token_version: 0, created_at: nowIso(), last_login_at: null });
    const c = ins('courses', { title_ar: 'اللغة العربية للمبتدئين', title: 'Arabic for Beginners (Sample Course)', category: 'Arabic Language', type: 'FREE', price: 0, currency: 'NGN', discount_pct: 0, instructor: 'Shaykh Ali Shehu Zaranda', description: 'A sample course with a short exam. The admin can edit or delete it and create new courses.', image: '', published: 1, created_by: 1, created_at: nowIso(), updated_at: nowIso() });
    const m1 = ins('modules', { course_id: c.id, title: 'Module 1: The Arabic Alphabet', description: 'Letters and sounds', position: 0 });
    const m2 = ins('modules', { course_id: c.id, title: 'Module 2: First Words', description: '', position: 1 });
    [[m1, 'Lesson 1: Intr
