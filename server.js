const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), crypto = require('crypto');
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex');
const DBURL = process.env.DATABASE_URL;
const pool = new Pool({ connectionString: DBURL, ssl: DBURL && !/localhost|127\.0\.0\.1/.test(DBURL) ? { rejectUnauthorized: false } : false });
const PERM = { '店長': ['kds', 'orders', 'menu', 'report', 'accounts'], '櫃台': ['orders', 'menu', 'report'], '廚房': ['kds'] };
const PAY = ['現金', '信用卡', 'LINE Pay', '街口支付'];

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '50kb' }));
app.use(express.static('public'));

const fail = (status, message) => Object.assign(new Error(message), { status });
const wrap = f => (q, s, n) => f(q, s, n).catch(e => {
  if (!e.status) console.error(e);
  s.status(e.status || 500).json({ error: e.status ? e.message : '伺服器發生錯誤，請稍後再試' });
});
const sign = u => {
  const p = Buffer.from(JSON.stringify({ ...u, exp: Date.now() + 12 * 3600e3 })).toString('base64url');
  return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
};
const verify = t => {
  try {
    const [p, s] = t.split('.');
    const e = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
    if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
    const u = JSON.parse(Buffer.from(p, 'base64url'));
    return u.exp > Date.now() ? u : null;
  } catch { return null; }
};
const auth = wrap(async (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const u = t && verify(t);
  if (t && !u) throw fail(401, '登入已過期，請重新登入');
  if (u && u.type === 'admin') {
    const r = await pool.query('select role from admins where u=$1', [u.name]);
    if (!r.rows[0]) throw fail(401, '帳號已停用');
    u.role = r.rows[0].role;
  }
  req.u = u || null;
  next();
});
const can = (u, p) => u && u.type === 'admin' && PERM[u.role].includes(p);
const need = p => (q, s, n) => {
  if (!q.u) return s.status(401).json({ error: '請先登入' });
  if (p && !can(q.u, p)) return s.status(403).json({ error: '沒有權限' });
  n();
};
const oid = p => { const n = parseInt(p, 10); if (!Number.isInteger(n)) throw fail(404, '找不到訂單'); return n; };
const fmt = r => ({ no: String(r.id).padStart(4, '0'), uid: r.uid, who: r.who, table: r.tbl, items: r.items, total: r.total, pay: r.pay, st: r.st, t: Number(r.t) });
const menuBody = b => {
  const v = { name: String(b.name || '').trim().slice(0, 60), cat: String(b.cat || '').trim().slice(0, 30), desc: String(b.desc || '').trim().slice(0, 200), price: Math.round(+b.price), stock: Math.round(+b.stock) };
  if (!v.name || !v.cat || !(v.price >= 0) || !(v.stock >= 0)) throw fail(400, '餐點資料不完整');
  return v;
};

/* ----- login ----- */
const tries = new Map();
app.post('/api/login', wrap(async (req, res) => {
  const { type, a, b } = req.body || {};
  const name = String(a || '').trim().slice(0, 30);
  if (!name) throw fail(400, '請填寫必要欄位');
  let u;
  if (type === 'member') {
    const phone = String(b || '');
    if (!/^09\d{8}$/.test(phone)) throw fail(400, '請輸入 09 開頭的 10 碼手機號碼');
    await pool.query('insert into members(phone,name) values($1,$2) on conflict do nothing', [phone, name]);
    const m = (await pool.query('select name from members where phone=$1', [phone])).rows[0];
    u = { type: 'member', name: m.name, id: phone };
  } else if (type === 'guest') {
    u = { type: 'guest', name, id: 'g:' + name };
  } else if (type === 'admin') {
    const now = Date.now(), t = (tries.get(req.ip) || []).filter(x => now - x < 9e5);
    if (t.length >= 10) throw fail(429, '嘗試次數過多，請 15 分鐘後再試');
    const r = (await pool.query('select * from admins where u=$1', [name])).rows[0];
    if (!r || !(await bcrypt.compare(String(b || ''), r.pw))) { t.push(now); tries.set(req.ip, t); throw fail(401, '帳號或密碼錯誤'); }
    u = { type: 'admin', name: r.u, role: r.role, id: 'a:' + r.u };
  } else throw fail(400, '登入類型無效');
  res.json({ token: sign(u), user: u });
}));

/* ----- state (polled by every device) ----- */
app.get('/api/state', auth, wrap(async (req, res) => {
  const q = s => pool.query(s).then(r => r.rows);
  const menu = await q('select id,cat,name,price,descr as "desc",stock,off from menu order by id');
  let orders = [];
  if (req.u) {
    const staff = can(req.u, 'orders') || can(req.u, 'kds') || can(req.u, 'report');
    const r = staff ? await pool.query('select * from orders order by id desc limit 5000')
                    : await pool.query('select * from orders where uid=$1 order by id desc limit 200', [req.u.id]);
    orders = r.rows.reverse().map(fmt);
  }
  const mgr = can(req.u, 'accounts');
  res.json({ menu, orders, members: mgr ? await q('select name,phone from members order by name') : [], admins: mgr ? await q('select u,role from admins order by u') : [] });
}));

/* ----- orders ----- */
app.post('/api/orders', auth, need(), wrap(async (req, res) => {
  const b = req.body || {}, list = Array.isArray(b.items) ? b.items.slice(0, 50) : [];
  if (!list.length) throw fail(400, '購物車是空的');
  if (!PAY.includes(b.pay)) throw fail(400, '付款方式無效');
  const c = await pool.connect();
  try {
    await c.query('begin');
    const items = [];
    for (const it of list) {
      const q = Math.round(+it.qty), id = Math.round(+it.id);
      if (!(q >= 1 && q <= 99) || !Number.isInteger(id)) throw fail(400, '數量或餐點無效');
      const r = await c.query('update menu set stock=stock-$1 where id=$2 and not off and stock>=$1 returning id,name,price', [q, id]);
      if (!r.rows[0]) throw fail(409, '有餐點已售完或庫存不足，請重新確認購物車');
      items.push({ id: r.rows[0].id, name: r.rows[0].name, price: r.rows[0].price, qty: q, note: String(it.note || '').slice(0, 100) });
    }
    const total = items.reduce((s, i) => s + i.price * i.qty, 0);
    const o = await c.query('insert into orders(uid,who,tbl,items,total,pay,t) values($1,$2,$3,$4,$5,$6,$7) returning *',
      [req.u.id, req.u.name, String(b.table || '').slice(0, 20), JSON.stringify(items), total, b.pay, Date.now()]);
    await c.query('commit');
    res.json(fmt(o.rows[0]));
  } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
}));

app.post('/api/orders/:no/cancel', auth, need(), wrap(async (req, res) => {
  const id = oid(req.params.no), adm = req.u.type === 'admin';
  if (adm && !can(req.u, 'orders')) throw fail(403, '沒有權限');
  const c = await pool.connect();
  try {
    await c.query('begin');
    const o = (await c.query('select * from orders where id=$1 for update', [id])).rows[0];
    if (!o || (!adm && o.uid !== req.u.id)) throw fail(404, '找不到訂單');
    if (adm ? o.st >= 2 : o.st !== 0) throw fail(409, '此訂單目前無法取消');
    for (const i of o.items) await c.query('update menu set stock=stock+$1 where id=$2', [i.qty, i.id]);
    await c.query('update orders set st=3 where id=$1', [id]);
    await c.query('commit');
    res.json({ ok: true });
  } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
}));

app.post('/api/orders/:no/advance', auth, need(), wrap(async (req, res) => {
  if (!can(req.u, 'orders') && !can(req.u, 'kds')) throw fail(403, '沒有權限');
  const r = await pool.query('update orders set st=st+1 where id=$1 and st<2 returning id', [oid(req.params.no)]);
  if (!r.rows[0]) throw fail(409, '此訂單狀態已變更');
  res.json({ ok: true });
}));

/* ----- menu ----- */
app.post('/api/menu', auth, need('menu'), wrap(async (req, res) => {
  const v = menuBody(req.body || {});
  await pool.query('insert into menu(cat,name,price,descr,stock) values($1,$2,$3,$4,$5)', [v.cat, v.name, v.price, v.desc, v.stock]);
  res.json({ ok: true });
}));
app.put('/api/menu/:id', auth, need('menu'), wrap(async (req, res) => {
  const v = menuBody(req.body || {});
  await pool.query('update menu set cat=$1,name=$2,price=$3,descr=$4,stock=$5 where id=$6', [v.cat, v.name, v.price, v.desc, v.stock, +req.params.id || 0]);
  res.json({ ok: true });
}));
app.post('/api/menu/:id/toggle', auth, need('menu'), wrap(async (req, res) => {
  await pool.query('update menu set off=not off where id=$1', [+req.params.id || 0]);
  res.json({ ok: true });
}));
app.delete('/api/menu/:id', auth, need('menu'), wrap(async (req, res) => {
  await pool.query('delete from menu where id=$1', [+req.params.id || 0]);
  res.json({ ok: true });
}));

/* ----- admins ----- */
app.post('/api/admins', auth, need('accounts'), wrap(async (req, res) => {
  const { u, p, role } = req.body || {}, name = String(u || '').trim().slice(0, 30);
  if (!name || String(p || '').length < 6) throw fail(400, '帳號必填，密碼至少 6 碼');
  if (!PERM[role]) throw fail(400, '角色無效');
  const r = await pool.query('insert into admins(u,pw,role) values($1,$2,$3) on conflict do nothing returning u', [name, await bcrypt.hash(String(p), 10), role]);
  if (!r.rows[0]) throw fail(409, '帳號已存在');
  res.json({ ok: true });
}));
app.delete('/api/admins/:u', auth, need('accounts'), wrap(async (req, res) => {
  if (req.params.u === 'admin') throw fail(400, '無法刪除主要店長帳號');
  await pool.query('delete from admins where u=$1', [req.params.u]);
  res.json({ ok: true });
}));

/* ----- startup ----- */
(async () => {
  await pool.query(`
    create table if not exists menu(id serial primary key, cat text not null, name text not null, price int not null, descr text default '', stock int not null default 0, off boolean not null default false);
    create table if not exists orders(id serial primary key, uid text not null, who text, tbl text default '', items jsonb not null, total int not null, pay text not null, st int not null default 0, t bigint not null);
    create table if not exists members(phone text primary key, name text not null);
    create table if not exists admins(u text primary key, pw text not null, role text not null);`);
  if (!(await pool.query('select 1 from menu limit 1')).rows[0]) {
    const seed = [['主餐','紅燒牛肉麵',180,'慢燉牛腱與手工麵條，湯頭濃郁。',30],['主餐','滷肉飯',60,'古早味滷肉，淋上特製滷汁。',50],['主餐','椒麻雞腿飯',150,'酥脆雞腿排，微麻帶辣。',20],['小菜','涼拌小黃瓜',45,'蒜香脆口，開胃小菜。',40],['小菜','炸豆腐',55,'外酥內嫩，附特調醬料。',25],['飲品','冬瓜檸檬',40,'清爽解膩，可調整冰量。',60],['飲品','珍珠奶茶',55,'台灣茶搭配 Q 彈珍珠。',60]];
    for (const s of seed) await pool.query('insert into menu(cat,name,price,descr,stock) values($1,$2,$3,$4,$5)', s);
  }
  if (!(await pool.query('select 1 from admins limit 1')).rows[0]) {
    if (!process.env.ADMIN_PASSWORD) console.warn('未設定 ADMIN_PASSWORD，店長密碼暫為 admin123，請盡快設定環境變數。');
    await pool.query('insert into admins(u,pw,role) values($1,$2,$3)', ['admin', await bcrypt.hash(process.env.ADMIN_PASSWORD || 'admin123', 10), '店長']);
  }
  app.listen(process.env.PORT || 3000, () => console.log('server ready'));
})().catch(e => { console.error(e); process.exit(1); });
