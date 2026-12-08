import crypto from 'node:crypto';
import {
  ensureTables,
  getSql,
  hashPassword,
  verifyPassword,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
  parseCookies
} from './_db.js';

export default async function handler(req, res) {
  try {
    await ensureTables();
    const sql = getSql();

    if (req.method === 'GET') {
      const user = await getSessionUser(req);
      return res.status(200).json({ user });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: '不支援的請求方法' });
    }

    const action = req.query.action || req.body?.action;

    if (action === 'logout') {
      const cookies = parseCookies(req);
      if (cookies.session_token) {
        await sql`DELETE FROM sessions WHERE token = ${cookies.session_token}`;
      }
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: '請輸入 Email 與密碼' });
    }

    if (action === 'register') {
      if (password.length < 6) {
        return res.status(400).json({ error: '密碼至少需要 6 個字元' });
      }
      const existing = await sql`SELECT id FROM users WHERE email = ${email} LIMIT 1`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個 Email 已經註冊過了' });
      }
      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO users (email, password_hash)
        VALUES (${email}, ${passwordHash})
        RETURNING id, email
      `;
      const user = inserted[0];
      const token = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 1000 * 60 * 60 * 24 * 7);
      await sql`
        INSERT INTO sessions (token, user_id, expires_at)
        VALUES (${token}, ${user.id}, ${expiresAt.toISOString()})
      `;
      setSessionCookie(res, token);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`
        SELECT id, email, password_hash
        FROM users
        WHERE email = ${email}
        LIMIT 1
      `;
      const user = rows[0];
      if (!user || !verifyPassword(password, user.password_hash)) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 1000 * 60 * 60 * 24 * 7);
      await sql`
        INSERT INTO sessions (token, user_id, expires_at)
        VALUES (${token}, ${user.id}, ${expiresAt.toISOString()})
      `;
      setSessionCookie(res, token);
      return res.status(200).json({ user: { id: user.id, email: user.email } });
    }

    return res.status(400).json({ error: '未知的操作' });
  } catch (err) {
    return res.status(500).json({ error: err.message || '伺服器發生錯誤' });
  }
}
