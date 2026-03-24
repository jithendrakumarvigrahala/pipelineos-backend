// server.js - PipelineOS Backend API
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const { pool, initDB } = require('./db');

const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'pipelineos-secret-change-in-production';

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  credentials: true
}));
app.use(express.json());

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });

// ─── Auth Middleware ──────────────────────────────────────────────────────────
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'No token' });
  const token = header.replace('Bearer ', '');
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (!req.user.isAdmin && !req.user.isManager) {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
function uid() { return '_' + Math.random().toString(36).substr(2, 9); }

// ─── Auth Routes ──────────────────────────────────────────────────────────────
app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  try {
    const result = await pool.query(
      'SELECT * FROM users WHERE LOWER(email) = LOWER($1)',
      [email.trim()]
    );
    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    const payload = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      isAdmin: user.is_admin,
      isManager: user.is_manager,
      podId: user.pod_id,
      colorIdx: user.color_idx
    };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: payload });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/auth/me', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, email, role, is_admin, is_manager, pod_id, color_idx, created_at FROM users WHERE id = $1',
      [req.user.id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    const u = result.rows[0];
    res.json({
      id: u.id, name: u.name, email: u.email, role: u.role,
      isAdmin: u.is_admin, isManager: u.is_manager,
      podId: u.pod_id, colorIdx: u.color_idx, createdAt: u.created_at
    });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Users Routes ─────────────────────────────────────────────────────────────
app.get('/api/users', auth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, email, role, is_admin, is_manager, pod_id, color_idx, created_at FROM users ORDER BY created_at ASC'
    );
    const users = result.rows.map(u => ({
      id: u.id, name: u.name, email: u.email, role: u.role,
      isAdmin: u.is_admin, isManager: u.is_manager,
      podId: u.pod_id, colorIdx: u.color_idx, createdAt: u.created_at
    }));
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/users', auth, adminOnly, async (req, res) => {
  const { name, email, password, role, podId, isManager } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email, and password required' });

  try {
    const existing = await pool.query('SELECT id FROM users WHERE LOWER(email) = LOWER($1)', [email]);
    if (existing.rows.length > 0) return res.status(400).json({ error: 'Email already exists' });

    const hash = await bcrypt.hash(password, 12);
    const id = uid();
    const colorIdx = Math.floor(Math.random() * 8);
    const admin = isManager === true;

    await pool.query(`
      INSERT INTO users (id, name, email, password_hash, role, is_admin, is_manager, pod_id, color_idx)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
    `, [id, name, email, hash, role || 'BDR', admin, admin, podId || null, colorIdx]);

    res.json({ success: true, user: { id, name, email, role: role || 'BDR', isAdmin: admin, isManager: admin, podId: podId || null, colorIdx } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/users/:id', auth, adminOnly, async (req, res) => {
  const { name, email, role, podId, isManager, password } = req.body;
  try {
    const updates = [];
    const vals = [];
    let i = 1;
    if (name) { updates.push(`name = $${i++}`); vals.push(name); }
    if (email) { updates.push(`email = $${i++}`); vals.push(email); }
    if (role) { updates.push(`role = $${i++}`); vals.push(role); }
    if (podId !== undefined) { updates.push(`pod_id = $${i++}`); vals.push(podId || null); }
    if (isManager !== undefined) {
      updates.push(`is_manager = $${i++}`); vals.push(isManager);
      updates.push(`is_admin = $${i++}`); vals.push(isManager);
    }
    if (password) {
      const hash = await bcrypt.hash(password, 12);
      updates.push(`password_hash = $${i++}`); vals.push(hash);
    }
    updates.push(`updated_at = NOW()`);
    vals.push(req.params.id);
    await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = $${i}`, vals);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/users/:id', auth, adminOnly, async (req, res) => {
  if (req.params.id === 'admin-master') return res.status(403).json({ error: 'Cannot delete master admin' });
  try {
    await pool.query('DELETE FROM users WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── PODs Routes ──────────────────────────────────────────────────────────────
app.get('/api/pods', auth, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM pods ORDER BY created_at ASC');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/pods', auth, adminOnly, async (req, res) => {
  const { name, focus, description, color } = req.body;
  if (!name) return res.status(400).json({ error: 'POD name required' });
  try {
    const id = uid();
    await pool.query(
      'INSERT INTO pods (id, name, focus, description, color, created_by) VALUES ($1,$2,$3,$4,$5,$6)',
      [id, name, focus || '', description || '', color || 'blue', req.user.id]
    );
    res.json({ success: true, pod: { id, name, focus, description, color: color || 'blue' } });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/pods/:id', auth, adminOnly, async (req, res) => {
  const { name, focus, description, color } = req.body;
  try {
    await pool.query(
      'UPDATE pods SET name=$1, focus=$2, description=$3, color=$4 WHERE id=$5',
      [name, focus || '', description || '', color || 'blue', req.params.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/pods/:id', auth, adminOnly, async (req, res) => {
  try {
    await pool.query('UPDATE users SET pod_id = NULL WHERE pod_id = $1', [req.params.id]);
    await pool.query('DELETE FROM pods WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Timesheets Routes ────────────────────────────────────────────────────────
app.get('/api/timesheets', auth, async (req, res) => {
  const { userId, startDate, endDate } = req.query;
  try {
    let query = 'SELECT * FROM timesheets WHERE 1=1';
    const vals = [];
    let i = 1;

    // Non-admins can only see their own
    if (!req.user.isAdmin && !req.user.isManager) {
      query += ` AND user_id = $${i++}`; vals.push(req.user.id);
    } else if (userId) {
      query += ` AND user_id = $${i++}`; vals.push(userId);
    }
    if (startDate) { query += ` AND date >= $${i++}`; vals.push(startDate); }
    if (endDate) { query += ` AND date <= $${i++}`; vals.push(endDate); }
    query += ' ORDER BY date DESC, updated_at DESC';

    const result = await pool.query(query, vals);
    res.json(result.rows.map(r => ({
      id: r.id, userId: r.user_id, date: r.date.toISOString().split('T')[0],
      li_requests: r.li_requests, emails_sent: r.emails_sent,
      calls_made: r.calls_made, calls_answered: r.calls_answered,
      meetings_scheduled: r.meetings_scheduled, meetings_done: r.meetings_done,
      updatedAt: r.updated_at
    })));
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/timesheets', auth, async (req, res) => {
  const { date, li_requests, emails_sent, calls_made, calls_answered, meetings_scheduled, meetings_done } = req.body;
  const userId = req.user.id;
  if (!date) return res.status(400).json({ error: 'Date required' });
  try {
    const id = uid();
    await pool.query(`
      INSERT INTO timesheets (id, user_id, date, li_requests, emails_sent, calls_made, calls_answered, meetings_scheduled, meetings_done, updated_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())
      ON CONFLICT (user_id, date) DO UPDATE SET
        li_requests = $4, emails_sent = $5, calls_made = $6,
        calls_answered = $7, meetings_scheduled = $8, meetings_done = $9,
        updated_at = NOW()
    `, [id, userId, date, li_requests||0, emails_sent||0, calls_made||0, calls_answered||0, meetings_scheduled||0, meetings_done||0]);
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Tasks Routes ─────────────────────────────────────────────────────────────
app.get('/api/tasks', auth, async (req, res) => {
  try {
    let query, vals;
    if (req.user.isAdmin || req.user.isManager) {
      query = 'SELECT * FROM tasks ORDER BY created_at DESC';
      vals = [];
    } else {
      query = 'SELECT * FROM tasks WHERE assignee_id = $1 ORDER BY created_at DESC';
      vals = [req.user.id];
    }
    const result = await pool.query(query, vals);
    res.json(result.rows.map(r => ({
      id: r.id, assigneeId: r.assignee_id, createdBy: r.created_by,
      title: r.title, description: r.description, type: r.type,
      dueDate: r.due_date, priority: r.priority, done: r.done,
      doneAt: r.done_at, createdAt: r.created_at
    })));
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/tasks', auth, adminOnly, async (req, res) => {
  const { assigneeId, title, description, type, dueDate, priority } = req.body;
  if (!assigneeId || !title) return res.status(400).json({ error: 'Assignee and title required' });
  try {
    const id = uid();
    await pool.query(`
      INSERT INTO tasks (id, assignee_id, created_by, title, description, type, due_date, priority)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
    `, [id, assigneeId, req.user.id, title, description || '', type || 'other', dueDate || null, priority || 'medium']);
    res.json({ success: true, id });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/tasks/:id', auth, async (req, res) => {
  const { done } = req.body;
  try {
    // Only assignee or admin can toggle
    const task = await pool.query('SELECT * FROM tasks WHERE id = $1', [req.params.id]);
    if (!task.rows[0]) return res.status(404).json({ error: 'Task not found' });
    if (!req.user.isAdmin && !req.user.isManager && task.rows[0].assignee_id !== req.user.id) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    await pool.query(
      'UPDATE tasks SET done=$1, done_at=$2 WHERE id=$3',
      [done, done ? new Date() : null, req.params.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/tasks/:id', auth, adminOnly, async (req, res) => {
  try {
    await pool.query('DELETE FROM tasks WHERE id = $1', [req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Report Settings ──────────────────────────────────────────────────────────
app.get('/api/report-settings', auth, adminOnly, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM report_settings WHERE id = 1');
    res.json(result.rows[0] || {});
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/report-settings', auth, adminOnly, async (req, res) => {
  const { managerEmail, scheduleTime, includeMetrics, includePods, includeLeaderboard, includeTasks } = req.body;
  try {
    await pool.query(`
      UPDATE report_settings SET
        manager_email=$1, schedule_time=$2,
        include_metrics=$3, include_pods=$4,
        include_leaderboard=$5, include_tasks=$6, updated_at=NOW()
      WHERE id=1
    `, [managerEmail, scheduleTime || '04:00', includeMetrics !== false, includePods !== false, includeLeaderboard !== false, includeTasks === true]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Excel Report Export ──────────────────────────────────────────────────────
app.get('/api/reports/export', auth, adminOnly, async (req, res) => {
  const { startDate, endDate } = req.query;
  try {
    const usersRes = await pool.query(
      "SELECT id, name, email, role, pod_id FROM users WHERE is_admin = FALSE ORDER BY name"
    );
    const users = usersRes.rows;

    let tsQuery = 'SELECT * FROM timesheets WHERE 1=1';
    const vals = [];
    let i = 1;
    if (startDate) { tsQuery += ` AND date >= $${i++}`; vals.push(startDate); }
    if (endDate) { tsQuery += ` AND date <= $${i++}`; vals.push(endDate); }
    tsQuery += ' ORDER BY date DESC';
    const tsRes = await pool.query(tsQuery, vals);
    const timesheets = tsRes.rows;

    const podsRes = await pool.query('SELECT * FROM pods');
    const pods = podsRes.rows;

    const tasksRes = await pool.query('SELECT * FROM tasks ORDER BY created_at DESC');
    const tasks = tasksRes.rows;

    res.json({ users, timesheets, pods, tasks });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ─── Health Check ─────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => res.json({ status: 'ok', time: new Date() }));

// ─── Start Server ─────────────────────────────────────────────────────────────
initDB().then(() => {
  app.listen(PORT, () => console.log(`🚀 PipelineOS API running on port ${PORT}`));
}).catch(err => {
  console.error('Failed to initialize DB:', err);
  process.exit(1);
});
