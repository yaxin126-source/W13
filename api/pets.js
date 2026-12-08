import { ensureTables, getSql, getSessionUser } from './_db.js';

export default async function handler(req, res) {
  try {
    await ensureTables();
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: '請先登入會員' });
    }

    const sql = getSql();

    if (req.method === 'GET') {
      const pets = await sql`
        SELECT id, name, species, size, note, created_at
        FROM pets
        WHERE user_id = ${user.id}
        ORDER BY created_at DESC
      `;
      return res.status(200).json({ pets });
    }

    if (req.method === 'POST') {
      const name = String(req.body?.name || '').trim();
      const species = String(req.body?.species || '').trim();
      const size = String(req.body?.size || '').trim();
      const note = String(req.body?.note || '').trim();

      if (!name || !species || !size) {
        return res.status(400).json({ error: '請填寫毛孩名字、種類與體型' });
      }

      const inserted = await sql`
        INSERT INTO pets (user_id, name, species, size, note)
        VALUES (${user.id}, ${name}, ${species}, ${size}, ${note})
        RETURNING id, name, species, size, note, created_at
      `;
      return res.status(201).json({ pet: inserted[0] });
    }

    if (req.method === 'DELETE') {
      const id = Number(req.query.id || req.body?.id);
      if (!id) {
        return res.status(400).json({ error: '缺少毛孩 ID' });
      }
      await sql`
        DELETE FROM pets
        WHERE id = ${id} AND user_id = ${user.id}
      `;
      return res.status(200).json({ ok: true });
    }

    return res.status(405).json({ error: '不支援的請求方法' });
  } catch (err) {
    return res.status(500).json({ error: err.message || '伺服器發生錯誤' });
  }
}
