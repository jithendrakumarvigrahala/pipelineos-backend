// db.js - Neon PostgreSQL connection and schema setup
const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'BDR',
        is_admin BOOLEAN DEFAULT FALSE,
        is_manager BOOLEAN DEFAULT FALSE,
        pod_id TEXT,
        color_idx INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS pods (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        focus TEXT,
        description TEXT,
        color TEXT DEFAULT 'blue',
        created_by TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS timesheets (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        date DATE NOT NULL,
        li_requests INTEGER DEFAULT 0,
        emails_sent INTEGER DEFAULT 0,
        calls_made INTEGER DEFAULT 0,
        calls_answered INTEGER DEFAULT 0,
        meetings_scheduled INTEGER DEFAULT 0,
        meetings_done INTEGER DEFAULT 0,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(user_id, date)
      );

      CREATE TABLE IF NOT EXISTS tasks (
        id TEXT PRIMARY KEY,
        assignee_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_by TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        type TEXT DEFAULT 'other',
        due_date DATE,
        priority TEXT DEFAULT 'medium',
        done BOOLEAN DEFAULT FALSE,
        done_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS report_settings (
        id INTEGER PRIMARY KEY DEFAULT 1,
        manager_email TEXT,
        schedule_time TEXT DEFAULT '04:00',
        include_metrics BOOLEAN DEFAULT TRUE,
        include_pods BOOLEAN DEFAULT TRUE,
        include_leaderboard BOOLEAN DEFAULT TRUE,
        include_tasks BOOLEAN DEFAULT FALSE,
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );

      INSERT INTO report_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
    `);

    // Ensure master admin exists
    const bcrypt = require('bcryptjs');
    const adminEmail = 'jithendrakumar.v@algonox.com';
    const existing = await client.query('SELECT id FROM users WHERE email = $1', [adminEmail]);
    if (existing.rows.length === 0) {
      const hash = await bcrypt.hash('AlgoTeam@123', 12);
      await client.query(`
        INSERT INTO users (id, name, email, password_hash, role, is_admin, is_manager, color_idx)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
      `, ['admin-master', 'Jithendrakumar V', adminEmail, hash, 'Manager', true, true, 0]);
      console.log('✅ Master admin created');
    }

    console.log('✅ Database initialized');
  } catch (err) {
    console.error('DB init error:', err);
    throw err;
  } finally {
    client.release();
  }
}

module.exports = { pool, initDB };
