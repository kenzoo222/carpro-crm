// CarPro CRM API — Cloudflare Pages Functions + D1
// Auth: a signed-in session cookie, or Cloudflare Access (Cf-Access-Authenticated-User-Email).

const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', ...extra } });
const bad = (msg, status = 400) => json({ error: msg }, status);

const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rand = (n = 32) => b64(crypto.getRandomValues(new Uint8Array(n)));

async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return b64(d);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return 'pbkdf2$100000$' + b64(salt) + '$' + b64(bits);
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith('pbkdf2$')) return false;
  const [, iter, saltB64, hashB64] = stored.split('$');
  const salt = Uint8Array.from(atob(saltB64.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: Number(iter), hash: 'SHA-256' }, key, 256);
  return b64(bits) === hashB64;
}

function cookieValue(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

function sessionCookie(token, maxAge = 60 * 60 * 24 * 30) {
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function currentEmail(request, env) {
  const accessEmail = (request.headers.get('Cf-Access-Authenticated-User-Email') || '').toLowerCase().trim();
  if (accessEmail) return { email: accessEmail, via: 'access' };
  const token = cookieValue(request, 'sid');
  if (!token) return null;
  const row = await env.DB.prepare("SELECT email FROM sessions WHERE token_hash = ? AND expires_at > datetime('now')")
    .bind(await sha256(token)).first();
  return row ? { email: row.email, via: 'session' } : null;
}


function csvCell(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

function csvResponse(text, filename) {
  return new Response('\ufeff' + text, {
    headers: {
      'content-type': 'text/csv; charset=utf-8',
      'content-disposition': 'attachment; filename="' + filename + '"',
    },
  });
}

async function ensureUser(env, email) {
  if (!email) return null;
  let row = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (!row) {
    const count = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
    const role = count && count.c === 0 ? 'admin' : 'staff';
    await env.DB.prepare('INSERT INTO users (email, name, role) VALUES (?, ?, ?)').bind(email, email.split('@')[0], role).run();
    row = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  }
  return row;
}

async function body(request) {
  try { return await request.json(); } catch { return {}; }
}

const num = (v) => (v === '' || v === null || v === undefined ? 0 : Number(v) || 0);
const str = (v) => (v === null || v === undefined ? '' : String(v));

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const parts = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
  const method = request.method;
  const ident = await currentEmail(request, env);

  try {
    const [resource, id] = parts;
    const q = Object.fromEntries(url.searchParams);

    if (!resource) return json({ ok: true, user });

    // ---- auth ----
    if (resource === 'bootstrap' && method === 'GET') {
      const c = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
      return json({ needs_admin: !c || c.c === 0 });
    }

    if (resource === 'bootstrap' && method === 'POST') {
      const c = await env.DB.prepare('SELECT COUNT(*) AS c FROM users').first();
      if (c && c.c > 0) return bad('already set up', 409);
      const b = await body(request);
      const email = str(b.email).toLowerCase().trim();
      if (!email || !str(b.password) || str(b.password).length < 8) return bad('الإيميل وباسورد 8 حروف على الأقل');
      const hash = await hashPassword(str(b.password));
      await env.DB.prepare("INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, 'admin', ?)")
        .bind(email, str(b.name) || email.split('@')[0], hash).run();
      const token = rand();
      await env.DB.prepare("INSERT INTO sessions (token_hash, email, expires_at) VALUES (?, ?, datetime('now','+30 days'))")
        .bind(await sha256(token), email).run();
      return json({ ok: true, user: { email, role: 'admin' } }, 200, { 'set-cookie': sessionCookie(token) });
    }

    if (resource === 'login' && method === 'POST') {
      const b = await body(request);
      const email = str(b.email).toLowerCase().trim();
      const row = email ? await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first() : null;
      const ok = row && row.active && await verifyPassword(str(b.password), row.password_hash);
      if (!ok) return bad('الإيميل أو الباسورد غلط', 401);
      const token = rand();
      await env.DB.prepare("INSERT INTO sessions (token_hash, email, expires_at) VALUES (?, ?, datetime('now','+30 days'))")
        .bind(await sha256(token), email).run();
      return json({ ok: true, user: { email, name: row.name, role: row.role, must_change: row.must_change } }, 200, { 'set-cookie': sessionCookie(token) });
    }

    if (resource === 'logout' && method === 'POST') {
      const token = cookieValue(request, 'sid');
      if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
      return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
    }

    if (resource === 'password' && method === 'POST') {
      if (!ident) return json({ error: 'unauthorized' }, 401);
      const b = await body(request);
      if (!str(b.password) || str(b.password).length < 8) return bad('الباسورد لازم 8 حروف على الأقل');
      const hash = await hashPassword(str(b.password));
      await env.DB.prepare('UPDATE users SET password_hash = ?, must_change = 0 WHERE email = ?').bind(hash, ident.email).run();
      return json({ ok: true });
    }

    if (!ident) return json({ error: 'unauthorized' }, 401);
    const user = await ensureUser(env, ident.email);
    if (!user || !user.active) return json({ error: 'forbidden' }, 403);

    // ---- me / users ----
    if (resource === 'me') return json({ user: { email: user.email, name: user.name, role: user.role, must_change: user.must_change, active: user.active } });

    if (resource === 'users') {
      if (user.role !== 'admin') return bad('admin only', 403);
      if (method === 'GET' && !id) {
        const { results } = await env.DB.prepare('SELECT email, name, role, active, created_at FROM users ORDER BY created_at').all();
        return json(results);
      }
      if (method === 'POST' && id && parts[2] === 'password') {
        const b = await body(request);
        if (!str(b.password) || str(b.password).length < 8) return bad('الباسورد لازم 8 حروف على الأقل');
        const target = decodeURIComponent(id).toLowerCase();
        await env.DB.prepare('UPDATE users SET password_hash = ?, must_change = 1 WHERE email = ?')
          .bind(await hashPassword(str(b.password)), target).run();
        await env.DB.prepare('DELETE FROM sessions WHERE email = ?').bind(target).run();
        return json({ ok: true });
      }
      if (method === 'POST' && !id) {
        const b = await body(request);
        const newEmail = str(b.email).toLowerCase().trim();
        const password = str(b.password);
        if (!newEmail || !newEmail.includes('@')) return bad('إيميل غير صحيح');
        if (password.length < 8) return bad('الباسورد لازم 8 حروف على الأقل');
        const exists = await env.DB.prepare('SELECT email FROM users WHERE email = ?').bind(newEmail).first();
        if (exists) return bad('الإيميل ده موجود بالفعل', 409);
        await env.DB.prepare("INSERT INTO users (email, name, role, password_hash, must_change, monthly_target) VALUES (?,?,?,?,1,?)")
          .bind(newEmail, str(b.name) || newEmail.split('@')[0], b.role === 'admin' ? 'admin' : 'staff', await hashPassword(password), num(b.monthly_target)).run();
        return json({ ok: true });
      }
      if (method === 'POST' && id && parts[2] === 'target') {
        const b = await body(request);
        await env.DB.prepare('UPDATE users SET monthly_target = ? WHERE email = ?')
          .bind(num(b.monthly_target), decodeURIComponent(id).toLowerCase()).run();
        return json({ ok: true });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        await env.DB.prepare('UPDATE users SET name = ?, role = ?, active = ?, monthly_target = COALESCE(?, monthly_target) WHERE email = ?')
          .bind(str(b.name), b.role === 'admin' ? 'admin' : 'staff', b.active ? 1 : 0, b.monthly_target === undefined ? null : num(b.monthly_target), decodeURIComponent(id).toLowerCase()).run();
        return json({ ok: true });
      }
    }

    // ---- stats ----
    if (resource === 'stats' && method === 'GET') {
      const one = async (sql, ...b) => (await env.DB.prepare(sql).bind(...b).first()) || {};
      const jobs = await one(`SELECT COUNT(*) AS total,
        SUM(CASE WHEN status IN ('new','quoted','approved','in_progress') THEN 1 ELSE 0 END) AS open,
        SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END) AS delivered FROM jobs`);
      const money = await one(`SELECT
        (SELECT COALESCE(SUM(price),0) FROM jobs WHERE status NOT IN ('cancelled')) AS revenue,
        (SELECT COALESCE(SUM(amount),0) FROM payments) AS collected`);
      const due = await one(`SELECT COUNT(*) AS c FROM followups WHERE done = 0 AND due_at <= date('now','localtime')`);
      const customers = await one('SELECT COUNT(*) AS c FROM customers');
      return json({
        jobs_total: jobs.total || 0,
        jobs_open: jobs.open || 0,
        jobs_delivered: jobs.delivered || 0,
        customers: customers.c || 0,
        revenue: money.revenue || 0,
        collected: money.collected || 0,
        outstanding: (money.revenue || 0) - (money.collected || 0),
        followups_due: due.c || 0,
      });
    }

    // ---- customers ----
    if (resource === 'customers') {
      if (method === 'GET' && !id) {
        const term = `%${(q.q || '').trim()}%`;
        const { results } = await env.DB.prepare(`
          SELECT c.*,
            (SELECT COUNT(*) FROM vehicles v WHERE v.customer_id = c.id) AS vehicles,
            (SELECT COUNT(*) FROM jobs j WHERE j.customer_id = c.id) AS jobs,
            (SELECT COALESCE(SUM(j.price),0) FROM jobs j WHERE j.customer_id = c.id AND j.status NOT IN ('cancelled')) AS total,
            (SELECT COALESCE(SUM(p.amount),0) FROM payments p JOIN jobs j ON j.id = p.job_id WHERE j.customer_id = c.id) AS paid
          FROM customers c
          WHERE (? = '' OR c.name LIKE ? OR c.phone LIKE ? OR c.phone2 LIKE ?)
          ORDER BY c.id DESC LIMIT 300`).bind((q.q || '').trim(), term, term, term).all();
        return json(results);
      }
      if (method === 'GET' && id) {
        const c = await env.DB.prepare('SELECT * FROM customers WHERE id = ?').bind(id).first();
        if (!c) return bad('not found', 404);
        const vehicles = (await env.DB.prepare('SELECT * FROM vehicles WHERE customer_id = ? ORDER BY id').bind(id).all()).results;
        const jobs = (await env.DB.prepare(`
          SELECT j.*, (SELECT COALESCE(SUM(amount),0) FROM payments p WHERE p.job_id = j.id) AS paid
          FROM jobs j WHERE j.customer_id = ? ORDER BY j.id DESC`).bind(id).all()).results;
        const quotes = (await env.DB.prepare('SELECT * FROM quotes WHERE customer_id = ? ORDER BY id DESC').bind(id).all()).results;
        return json({ customer: c, vehicles, jobs, quotes });
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!str(b.name).trim()) return bad('الاسم مطلوب');
        const r = await env.DB.prepare('INSERT INTO customers (name, phone, phone2, address, notes, make, model, year, source_staff, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)')
          .bind(str(b.name).trim(), str(b.phone), str(b.phone2), str(b.address), str(b.notes), str(b.make), str(b.model), str(b.year), str(b.source_staff) || user.email, user.email).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        await env.DB.prepare('UPDATE customers SET name=?, phone=?, phone2=?, address=?, notes=?, make=?, model=?, year=?, source_staff=?, commission=?, commission_paid=? WHERE id=?')
          .bind(str(b.name).trim(), str(b.phone), str(b.phone2), str(b.address), str(b.notes), str(b.make), str(b.model), str(b.year), str(b.source_staff), num(b.commission), b.commission_paid ? 1 : 0, id).run();
        return json({ ok: true });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM payments WHERE job_id IN (SELECT id FROM jobs WHERE customer_id = ?)').bind(id).run();
        await env.DB.prepare('DELETE FROM followups WHERE customer_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM quotes WHERE customer_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM jobs WHERE customer_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM vehicles WHERE customer_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM customers WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- vehicles ----
    if (resource === 'vehicles') {
      if (method === 'POST') {
        const b = await body(request);
        if (!b.customer_id) return bad('customer required');
        const r = await env.DB.prepare('INSERT INTO vehicles (customer_id, make, model, year, plate, color, notes) VALUES (?,?,?,?,?,?,?)')
          .bind(b.customer_id, str(b.make), str(b.model), str(b.year), str(b.plate), str(b.color), str(b.notes)).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        await env.DB.prepare('UPDATE vehicles SET make=?, model=?, year=?, plate=?, color=?, notes=? WHERE id=?')
          .bind(str(b.make), str(b.model), str(b.year), str(b.plate), str(b.color), str(b.notes), id).run();
        return json({ ok: true });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('UPDATE jobs SET vehicle_id = NULL WHERE vehicle_id = ?').bind(id).run();
        await env.DB.prepare('UPDATE quotes SET vehicle_id = NULL WHERE vehicle_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM vehicles WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- jobs ----
    if (resource === 'jobs') {
      if (method === 'GET' && !id) {
        const term = `%${(q.q || '').trim()}%`;
        const { results } = await env.DB.prepare(`
          SELECT j.*, c.name AS customer_name, c.phone AS customer_phone,
                 v.make AS v_make, v.model AS v_model, v.plate AS v_plate,
                 (SELECT COALESCE(SUM(amount),0) FROM payments p WHERE p.job_id = j.id) AS paid
          FROM jobs j
          JOIN customers c ON c.id = j.customer_id
          LEFT JOIN vehicles v ON v.id = j.vehicle_id
          WHERE (? = '' OR j.status = ?)
            AND (? = '' OR c.name LIKE ? OR j.title LIKE ? OR v.plate LIKE ? OR j.film_type LIKE ?)
          ORDER BY j.id DESC LIMIT 300`)
          .bind(q.status || '', q.status || '', (q.q || '').trim(), term, term, term, term).all();
        return json(results);
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!b.customer_id) return bad('customer required');
        const r = await env.DB.prepare(`INSERT INTO jobs (customer_id, vehicle_id, title, film_type, area, status, price, due_date, notes, created_by)
          VALUES (?,?,?,?,?,?,?,?,?,?)`)
          .bind(b.customer_id, b.vehicle_id || null, str(b.title), str(b.film_type), str(b.area), str(b.status) || 'new', num(b.price), str(b.due_date), str(b.notes), user.email).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        await env.DB.prepare(`UPDATE jobs SET vehicle_id=?, title=?, film_type=?, area=?, status=?, price=?, due_date=?, notes=?, updated_at=datetime('now') WHERE id=?`)
          .bind(b.vehicle_id || null, str(b.title), str(b.film_type), str(b.area), str(b.status), num(b.price), str(b.due_date), str(b.notes), id).run();
        return json({ ok: true });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM payments WHERE job_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM followups WHERE job_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM jobs WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- payments ----
    if (resource === 'payments') {
      if (method === 'GET' && !id) {
        const { results } = await env.DB.prepare(`
          SELECT p.*, c.name AS customer_name, j.title AS job_title
          FROM payments p JOIN jobs j ON j.id = p.job_id JOIN customers c ON c.id = j.customer_id
          ORDER BY p.id DESC LIMIT 200`).all();
        return json(results);
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!b.job_id || !num(b.amount)) return bad('المبلغ مطلوب');
        const r = await env.DB.prepare('INSERT INTO payments (job_id, amount, method, note, paid_at, created_by) VALUES (?,?,?,?,?,?)')
          .bind(b.job_id, num(b.amount), str(b.method) || 'cash', str(b.note), str(b.paid_at) || new Date().toISOString().slice(0, 10), user.email).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM payments WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- quotes ----
    if (resource === 'quotes') {
      if (method === 'GET' && !id) {
        const { results } = await env.DB.prepare(`
          SELECT qt.*, c.name AS customer_name
          FROM quotes qt JOIN customers c ON c.id = qt.customer_id
          ORDER BY qt.id DESC LIMIT 200`).all();
        return json(results);
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!b.customer_id) return bad('customer required');
        const items = Array.isArray(b.items) ? b.items : [];
        const total = items.reduce((s, it) => s + num(it.qty || 1) * num(it.price), 0);
        const r = await env.DB.prepare('INSERT INTO quotes (customer_id, vehicle_id, title, items, total, status, notes, created_by) VALUES (?,?,?,?,?,?,?,?)')
          .bind(b.customer_id, b.vehicle_id || null, str(b.title), JSON.stringify(items), total, str(b.status) || 'draft', str(b.notes), user.email).run();
        return json({ id: r.meta.last_row_id, total });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        const items = Array.isArray(b.items) ? b.items : [];
        const total = items.reduce((s, it) => s + num(it.qty || 1) * num(it.price), 0);
        await env.DB.prepare('UPDATE quotes SET vehicle_id=?, title=?, items=?, total=?, status=?, notes=? WHERE id=?')
          .bind(b.vehicle_id || null, str(b.title), JSON.stringify(items), total, str(b.status), str(b.notes), id).run();
        return json({ ok: true, total });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM quotes WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- followups ----
    if (resource === 'followups') {
      if (method === 'GET') {
        const { results } = await env.DB.prepare(`
          SELECT f.*, c.name AS customer_name, c.phone AS customer_phone, j.title AS job_title
          FROM followups f
          LEFT JOIN customers c ON c.id = f.customer_id
          LEFT JOIN jobs j ON j.id = f.job_id
          WHERE (? = 'all' OR f.done = 0)
          ORDER BY f.done ASC, f.due_at ASC LIMIT 300`).bind(q.scope || 'open').all();
        return json(results);
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!str(b.due_at)) return bad('التاريخ مطلوب');
        const r = await env.DB.prepare('INSERT INTO followups (customer_id, job_id, due_at, note, created_by) VALUES (?,?,?,?,?)')
          .bind(b.customer_id || null, b.job_id || null, str(b.due_at), str(b.note), user.email).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        await env.DB.prepare('UPDATE followups SET done=?, note=?, due_at=? WHERE id=?')
          .bind(b.done ? 1 : 0, str(b.note), str(b.due_at), id).run();
        return json({ ok: true });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM followups WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }


    // ---- branches ----
    if (resource === 'branches') {
      if (method === 'GET') {
        const { results } = await env.DB.prepare('SELECT * FROM branches ORDER BY sort, id').all();
        return json(results);
      }
      if (method === 'POST') {
        if (user.role !== 'admin') return bad('admin only', 403);
        const b = await body(request);
        const r = await env.DB.prepare('INSERT INTO branches (name_ar, name_en, address_ar, map_url, phone, sort) VALUES (?,?,?,?,?,?)')
          .bind(str(b.name_ar), str(b.name_en), str(b.address_ar), str(b.map_url), str(b.phone), num(b.sort)).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        if (user.role !== 'admin') return bad('admin only', 403);
        const b = await body(request);
        await env.DB.prepare('UPDATE branches SET name_ar=?, name_en=?, address_ar=?, map_url=?, phone=?, sort=? WHERE id=?')
          .bind(str(b.name_ar), str(b.name_en), str(b.address_ar), str(b.map_url), str(b.phone), num(b.sort), id).run();
        return json({ ok: true });
      }
    }

    // ---- appointments ----
    if (resource === 'appointments') {
      if (method === 'GET' && !id) {
        const { results } = await env.DB.prepare(`
          SELECT a.*, c.name AS customer_name, c.phone AS customer_phone, c.make, c.model, c.year,
                 b.name_ar AS branch_name
          FROM appointments a
          JOIN customers c ON c.id = a.customer_id
          JOIN branches b ON b.id = a.branch_id
          WHERE (? = '' OR a.date = ?)
            AND (? = '' OR a.branch_id = ?)
            AND (? = '' OR a.status = ?)
          ORDER BY a.date, a.time LIMIT 400`)
          .bind(q.date || '', q.date || '', q.branch || '', q.branch || '', q.status || '', q.status || '').all();
        return json(results);
      }
      if (method === 'POST') {
        const b = await body(request);
        if (!b.customer_id || !b.branch_id || !str(b.date) || !str(b.time)) return bad('العميل والفرع والتاريخ والوقت مطلوبين');
        const clash = await env.DB.prepare("SELECT id FROM appointments WHERE branch_id = ? AND date = ? AND time = ? AND status <> 'cancelled'")
          .bind(b.branch_id, str(b.date), str(b.time)).first();
        if (clash) return bad('الميعاد ده محجوز في الفرع', 409);
        const r = await env.DB.prepare('INSERT INTO appointments (customer_id, branch_id, date, time, services, status, notes, created_by) VALUES (?,?,?,?,?,?,?,?)')
          .bind(b.customer_id, b.branch_id, str(b.date), str(b.time), JSON.stringify(Array.isArray(b.services) ? b.services : []), str(b.status) || 'booked', str(b.notes), user.email).run();
        return json({ id: r.meta.last_row_id });
      }
      if (method === 'PUT' && id) {
        const b = await body(request);
        if (str(b.date) && str(b.time) && b.branch_id) {
          const clash = await env.DB.prepare("SELECT id FROM appointments WHERE branch_id = ? AND date = ? AND time = ? AND status <> 'cancelled' AND id <> ?")
            .bind(b.branch_id, str(b.date), str(b.time), id).first();
          if (clash) return bad('الميعاد ده محجوز في الفرع', 409);
        }
        await env.DB.prepare('UPDATE appointments SET branch_id=?, date=?, time=?, services=?, status=?, notes=? WHERE id=?')
          .bind(b.branch_id, str(b.date), str(b.time), JSON.stringify(Array.isArray(b.services) ? b.services : []), str(b.status), str(b.notes), id).run();
        return json({ ok: true });
      }
      if (method === 'DELETE' && id) {
        await env.DB.prepare('DELETE FROM appointments WHERE id = ?').bind(id).run();
        return json({ ok: true });
      }
    }

    // ---- commissions ----
    if (resource === 'commissions' && method === 'GET') {
      const month = q.month || new Date().toISOString().slice(0, 7);
      const isAdmin = user.role === 'admin';
      const rows = await env.DB.prepare(`
        SELECT COALESCE(c.source_staff, c.created_by) AS staff,
               COUNT(*) AS customers,
               COALESCE(SUM(c.commission),0) AS commission,
               COALESCE(SUM(CASE WHEN c.commission_paid = 1 THEN c.commission ELSE 0 END),0) AS paid
        FROM customers c
        WHERE substr(c.created_at,1,7) = ?
          AND (? = 1 OR COALESCE(c.source_staff, c.created_by) = ?)
        GROUP BY staff ORDER BY customers DESC`)
        .bind(month, isAdmin ? 1 : 0, user.email).all();
      const staff = await env.DB.prepare('SELECT email, name, role, monthly_target FROM users WHERE active = 1').all();
      return json({ month, rows: rows.results, staff: staff.results });
    }

    // ---- reports (CSV) ----
    if (resource === 'reports' && id === 'appointments.csv' && method === 'GET') {
      const { results } = await env.DB.prepare(`
        SELECT a.date, a.time, b.name_ar AS branch, c.name AS customer, c.phone, c.make, c.model, c.year, a.services, a.status
        FROM appointments a JOIN customers c ON c.id = a.customer_id JOIN branches b ON b.id = a.branch_id
        WHERE (? = '' OR a.date >= ?) AND (? = '' OR a.date <= ?) ORDER BY a.date, a.time`)
        .bind(q.from || '', q.from || '', q.to || '', q.to || '').all();
      const lines = ['التاريخ,الوقت,الفرع,العميل,الموبايل,الماركة,الموديل,السنة,الخدمات,الحالة'];
      for (const r of results) {
        const svc = (() => { try { return JSON.parse(r.services || '[]').join(' | '); } catch { return ''; } })();
        lines.push([r.date, r.time, r.branch, r.customer, r.phone, r.make, r.model, r.year, svc, r.status].map(csvCell).join(','));
      }
      return csvResponse(lines.join('\n'), 'appointments.csv');
    }

    if (resource === 'reports' && id === 'customers.csv' && method === 'GET') {
      const { results } = await env.DB.prepare(`
        SELECT c.id, c.name, c.phone, c.make, c.model, c.year, COALESCE(c.source_staff, c.created_by) AS staff, c.created_at
        FROM customers c WHERE (? = '' OR c.created_at >= ?) ORDER BY c.id`)
        .bind(q.from || '', q.from || '').all();
      const lines = ['#,العميل,الموبايل,الماركة,الموديل,السنة,الموظف,تاريخ التسجيل'];
      for (const r of results) lines.push([r.id, r.name, r.phone, r.make, r.model, r.year, r.staff, r.created_at].map(csvCell).join(','));
      return csvResponse(lines.join('\n'), 'customers.csv');
    }

    if (resource === 'reports' && id === 'commissions.csv' && method === 'GET') {
      const month = q.month || new Date().toISOString().slice(0, 7);
      const { results } = await env.DB.prepare(`
        SELECT COALESCE(source_staff, created_by) AS staff, COUNT(*) AS customers,
               COALESCE(SUM(commission),0) AS total,
               COALESCE(SUM(CASE WHEN commission_paid = 1 THEN commission ELSE 0 END),0) AS paid
        FROM customers WHERE substr(created_at,1,7) = ? GROUP BY staff`)
        .bind(month).all();
      const lines = ['الشهر,الموظف,عدد العملاء,إجمالي العمولة,المدفوع'];
      for (const r of results) lines.push([month, r.staff, r.customers, r.total, r.paid].map(csvCell).join(','));
      return csvResponse(lines.join('\n'), 'commissions-' + month + '.csv');
    }

    return bad('not found', 404);
  } catch (err) {
    return json({ error: 'server_error', detail: String(err && err.message || err) }, 500);
  }
}
