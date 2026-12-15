require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
app.set('trust proxy', 1);
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DB_FILE = path.join(ROOT, 'store.db');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new sqlite3.Database(DB_FILE);
const run = (sql, p=[]) => new Promise((resolve,reject)=>db.run(sql,p,function(e){e?reject(e):resolve({id:this.lastID,changes:this.changes})}));
const get = (sql,p=[]) => new Promise((resolve,reject)=>db.get(sql,p,(e,r)=>e?reject(e):resolve(r)));
const all = (sql,p=[]) => new Promise((resolve,reject)=>db.all(sql,p,(e,r)=>e?reject(e):resolve(r)));
const clean = v => String(v ?? '').trim();
const money = n => Math.round(Number(n)*100)/100;
const emailOk = s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);

// Телефон -> только цифры (8XXXXXXXXXX и 10 цифр приводятся к 7XXXXXXXXXX)
const normPhone = raw => {
  let d = String(raw || '').replace(/\D/g,'');
  if (d.length === 11 && d[0] === '8') d = '7' + d.slice(1);
  else if (d.length === 10) d = '7' + d;
  return d.length >= 11 && d.length <= 15 ? d : null;
};
const phoneEmail = d => `${d}@phone.local`;

async function initDb() {
  await run('PRAGMA foreign_keys=ON');
  await run(`CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT, company TEXT NOT NULL,
    contact_name TEXT NOT NULL, email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    phone TEXT NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer' CHECK(role IN ('customer','admin')),
    status TEXT NOT NULL DEFAULT 'approved' CHECK(status IN ('pending','approved','blocked')),
    guest INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  const cols = await all('PRAGMA table_info(users)');
  if (!cols.some(c=>c.name==='guest')) await run('ALTER TABLE users ADD COLUMN guest INTEGER NOT NULL DEFAULT 0');

  await run(`CREATE TABLE IF NOT EXISTS categories(
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS products(
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, sku TEXT UNIQUE,
    description TEXT DEFAULT '', category_id INTEGER, price REAL NOT NULL CHECK(price>=0),
    unit TEXT NOT NULL DEFAULT 'шт.', min_qty INTEGER NOT NULL DEFAULT 1,
    stock INTEGER NOT NULL DEFAULT 0, image TEXT DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(category_id) REFERENCES categories(id) ON DELETE SET NULL
  )`);
  await run(`CREATE TABLE IF NOT EXISTS orders(
    id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'new',
    total REAL NOT NULL, delivery_address TEXT NOT NULL, comment TEXT DEFAULT '',
    customer_name TEXT NOT NULL, customer_phone TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
  const oc = await all('PRAGMA table_info(orders)');
  if (!oc.some(c=>c.name==='issued_at')) await run('ALTER TABLE orders ADD COLUMN issued_at TEXT');
  await run(`CREATE TABLE IF NOT EXISTS order_items(
    id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL, product_id INTEGER,
    product_name TEXT NOT NULL, sku TEXT, unit TEXT NOT NULL, price REAL NOT NULL,
    quantity INTEGER NOT NULL, line_total REAL NOT NULL,
    FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE,
    FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE SET NULL
  )`);

  // Владелец: создаётся в БД при запуске; если уже есть — обновляется пароль
  const adminEmail = clean(process.env.ADMIN_EMAIL || 'gsarkisan174@gmail.com').toLowerCase();
  const adminPassword = String(process.env.ADMIN_PASSWORD || '19811986');
  const adminName = process.env.ADMIN_NAME || 'Владелец';
  if (emailOk(adminEmail) && adminPassword) {
    const hash = await bcrypt.hash(adminPassword,12);
    const existing = await get('SELECT id FROM users WHERE email=?',[adminEmail]);
    if (!existing) {
      await run(`INSERT INTO users(company,contact_name,email,phone,password_hash,role,status,guest)
        VALUES(?,?,?,?,?,'admin','approved',0)`,[adminName,adminName,adminEmail,'-',hash]);
      console.log('Admin account created');
    } else {
      await run(`UPDATE users SET password_hash=?,role='admin',status='approved',guest=0 WHERE id=?`,[hash,existing.id]);
      console.log('Admin account updated');
    }
  }
}

app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'1mb'}));
app.use(express.urlencoded({extended:false,limit:'1mb'}));
app.use(session({
  store:new SQLiteStore({db:'sessions.sqlite',dir:ROOT,table:'sessions'}),
  secret:process.env.SESSION_SECRET || 'development-only-change-this-secret',
  resave:false,saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:7*24*60*60*1000}
}));
app.use('/uploads',express.static(UPLOAD_DIR,{maxAge:'7d'}));

const authLimiter = rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:'draft-7',legacyHeaders:false});
const requireAuth = (req,res,next)=>req.session.user?next():res.status(401).json({error:'Войдите или зарегистрируйтесь.'});
const requireAdmin = (req,res,next)=>req.session.user?.role==='admin'?next():res.status(403).json({error:'Недостаточно прав.'});
const requireCustomer = async (req,res,next)=>{
  try{
    if(!req.session.user||req.session.user.role!=='customer')return res.status(403).json({error:'Это действие доступно клиенту.'});
    const u=await get('SELECT status FROM users WHERE id=?',[req.session.user.id]);
    if(!u||u.status!=='approved')return res.status(403).json({error:'Доступ отключён. Обратитесь к поставщику.'});
    next();
  }catch(e){next(e);}
};
const publicUser = u => ({id:u.id,company:u.company,contactName:u.contact_name,email:u.email,phone:u.phone,role:u.role,status:u.status});

function startSession(req,res,next,user,code=200){
  req.session.regenerate(err=>{
    if(err)return next(err);
    req.session.user=publicUser(user);
    if(user.role==='customer')req.session.cookie.maxAge=90*24*60*60*1000;
    req.session.save(err2=>err2?next(err2):res.status(code).json({user:req.session.user}));
  });
}

async function notifyOrder(id,total,who,phone,address,comment,lines){
  if(!process.env.TG_BOT_TOKEN||!process.env.TG_CHAT_ID)return;
  const text=`🛒 Новый заказ №${id}\nКлиент: ${who}\nТелефон: ${phone}\nАдрес: ${address}\n`+
    (comment?`Комментарий: ${comment}\n`:'')+
    lines.map(x=>`• ${x.p.name} × ${x.qty} ${x.p.unit} = ${x.line} ₽`).join('\n')+`\n\nИтого: ${total} ₽`;
  try{await fetch(`https://api.telegram.org/bot${process.env.TG_BOT_TOKEN}/sendMessage`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({chat_id:process.env.TG_CHAT_ID,text})});}
  catch(e){console.error('Telegram notify failed',e.message);}
}

app.get('/api/health',(req,res)=>res.json({ok:true,service:'optmarket'}));
app.get('/api/auth/me',(req,res)=>res.json({user:req.session.user||null}));

// Регистрация клиента: имя + телефон + пароль
app.post('/api/auth/register',authLimiter,async(req,res,next)=>{
  try{
    const name=clean(req.body.name).replace(/\s+/g,' ').slice(0,100),d=normPhone(req.body.phone),password=String(req.body.password||'');
    if(name.length<2)return res.status(400).json({error:'Введите название магазина или имя (минимум 2 символа).'});
    if(!d)return res.status(400).json({error:'Введите корректный номер телефона.'});
    if(password.length<6||password.length>100)return res.status(400).json({error:'Пароль должен быть от 6 символов.'});
    if(await get('SELECT id FROM users WHERE email=?',[phoneEmail(d)]))return res.status(409).json({error:'Этот телефон уже зарегистрирован. Войдите.'});
    const hash=await bcrypt.hash(password,10);
    const r=await run(`INSERT INTO users(company,contact_name,email,phone,password_hash,role,status,guest)
      VALUES(?,?,?,?,?,'customer','approved',0)`,[name,name,phoneEmail(d),'+'+d,hash]);
    const user=await get('SELECT * FROM users WHERE id=?',[r.id]);
    startSession(req,res,next,user,201);
  }catch(e){
    if(String(e.message).includes('UNIQUE'))return res.status(409).json({error:'Этот телефон уже зарегистрирован. Войдите.'});
    next(e);
  }
});

// Вход: клиент — по телефону, владелец — по email
app.post('/api/auth/login',authLimiter,async(req,res,next)=>{
  try{
    const login=clean(req.body.login??req.body.email),password=String(req.body.password||'');
    let user=null;
    if(login.includes('@')){
      user=await get(`SELECT * FROM users WHERE email=? AND role='admin' AND guest=0`,[login.toLowerCase()]);
    }else{
      const d=normPhone(login);
      if(d)user=await get(`SELECT * FROM users WHERE email=? AND role='customer'`,[phoneEmail(d)]);
    }
    if(!user||!(await bcrypt.compare(password,user.password_hash)))return res.status(401).json({error:'Неверный телефон/email или пароль.'});
    if(user.status!=='approved')return res.status(403).json({error:'Доступ отключён. Обратитесь к поставщику.'});
    startSession(req,res,next,user);
  }catch(e){next(e);}
});
app.post('/api/auth/logout',requireAuth,(req,res)=>req.session.destroy(err=>{
  if(err) return res.status(500).json({error:'Не удалось завершить сессию.'});
  res.clearCookie('connect.sid').json({ok:true});
}));

app.get('/api/categories',requireAuth,async(req,res,next)=>{
  try{res.json(await all('SELECT * FROM categories ORDER BY name'));}catch(e){next(e);}
});
app.get('/api/products',requireAuth,async(req,res,next)=>{
  try{
    const {q,category,sort}=req.query;
    const order=({price_asc:'p.price ASC',price_desc:'p.price DESC',name:'p.name COLLATE NOCASE ASC',new:'p.id DESC'})[sort]||'p.id DESC';
    const where=['p.active=1'],params=[];
    if(clean(q)){where.push('(p.name LIKE ? OR p.sku LIKE ? OR p.description LIKE ?)');params.push(`%${clean(q)}%`,`%${clean(q)}%`,`%${clean(q)}%`);}
    if(category && Number.isInteger(Number(category))){where.push('p.category_id=?');params.push(Number(category));}
    res.json(await all(`SELECT p.id,p.name,p.sku,p.description,p.price,p.unit,p.min_qty,p.stock,p.image,p.category_id,c.name category_name
      FROM products p LEFT JOIN categories c ON c.id=p.category_id WHERE ${where.join(' AND ')} ORDER BY ${order}`,params));
  }catch(e){next(e);}
});

app.get('/api/account/orders',requireAuth,requireCustomer,async(req,res,next)=>{
  try{
    const orders=await all('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC',[req.session.user.id]);
    for(const o of orders)o.items=await all('SELECT * FROM order_items WHERE order_id=?',[o.id]);
    res.json(orders);
  }catch(e){next(e);}
});
app.post('/api/orders',requireAuth,requireCustomer,async(req,res,next)=>{
  try{
    const items=Array.isArray(req.body.items)?req.body.items:[],address=clean(req.body.deliveryAddress),comment=clean(req.body.comment);
    const name=clean(req.body.customerName).slice(0,100),phone=clean(req.body.customerPhone).slice(0,40);
    if(!items.length||items.length>100||!address||!name||!phone)return res.status(400).json({error:'Заполните имя, телефон, адрес и проверьте корзину.'});
    const normalized=new Map();
    for(const item of items){const id=Number(item.productId),qty=Number(item.quantity);
      if(!Number.isInteger(id)||!Number.isInteger(qty)||qty<1||qty>100000)return res.status(400).json({error:'Некорректное количество товара.'});
      normalized.set(id,(normalized.get(id)||0)+qty);
    }
    await run('BEGIN IMMEDIATE');
    let order,total=0;const lines=[];
    try{
      for(const [id,qty] of normalized){
        const p=await get('SELECT * FROM products WHERE id=? AND active=1',[id]);
        if(!p)throw Error('Один из товаров больше недоступен. Обновите корзину.');
        if(qty<p.min_qty)throw Error(`Минимальный заказ для «${p.name}» — ${p.min_qty} ${p.unit}.`);
        if(qty>p.stock)throw Error(`Недостаточно товара «${p.name}». Доступно: ${p.stock}.`);
        const line=money(p.price*qty);total=money(total+line);lines.push({p,qty,line});
      }
      order=await run(`INSERT INTO orders(user_id,total,delivery_address,comment,customer_name,customer_phone)
        VALUES(?,?,?,?,?,?)`,[req.session.user.id,total,address,comment,name,phone]);
      for(const x of lines){
        await run(`INSERT INTO order_items(order_id,product_id,product_name,sku,unit,price,quantity,line_total)
          VALUES(?,?,?,?,?,?,?,?)`,[order.id,x.p.id,x.p.name,x.p.sku,x.p.unit,x.p.price,x.qty,x.line]);
        await run('UPDATE products SET stock=stock-? WHERE id=?',[x.qty,x.p.id]);
      }
      await run('COMMIT');
    }catch(e){await run('ROLLBACK');throw e;}
    const company=req.session.user.company;
    notifyOrder(order.id,total,name===company?company:`${company} (${name})`,phone,address,comment,lines);
    res.status(201).json({message:'Заказ оформлен.',orderId:order.id,total});
  }catch(e){
    if(/Минимальный|Недостаточно|недоступен/.test(e.message))return res.status(400).json({error:e.message});
    next(e);
  }
});

const storage=multer.diskStorage({destination:UPLOAD_DIR,filename:(req,file,cb)=>cb(null,`${Date.now()}-${crypto.randomBytes(5).toString('hex')}${path.extname(file.originalname).toLowerCase()}`)});
const upload=multer({storage,limits:{fileSize:5*1024*1024},fileFilter:(req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp','image/gif'].includes(file.mimetype))});
app.post('/api/admin/upload',requireAuth,requireAdmin,upload.single('image'),(req,res)=>{
  if(!req.file)return res.status(400).json({error:'Выберите изображение JPG, PNG, WEBP или GIF до 5 МБ.'});
  res.json({image:`/uploads/${req.file.filename}`});
});
app.get('/api/admin/summary',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    const [customers,orders,products,revenue]=await Promise.all([
      get("SELECT COUNT(*) n FROM users WHERE role='customer' AND email LIKE '%@phone.local'"),
      get('SELECT COUNT(*) n FROM orders'),
      get('SELECT COUNT(*) n FROM products WHERE active=1'),
      get("SELECT COALESCE(SUM(total),0) n FROM orders WHERE status!='cancelled'")
    ]);
    res.json({customers:customers.n,orders:orders.n,products:products.n,revenue:revenue.n,pending:0});
  }catch(e){next(e);}
});
app.get('/api/admin/orders/latest',requireAuth,requireAdmin,async(req,res,next)=>{
  try{res.json(await get("SELECT COALESCE(MAX(id),0) lastId, COALESCE(SUM(status='new'),0) newCount FROM orders"));}catch(e){next(e);}
});

// Клиенты (зарегистрированные магазины)
app.get('/api/admin/clients',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    res.json(await all(`SELECT u.id,u.company name,u.phone,u.status,u.created_at,
      (SELECT COUNT(*) FROM orders o WHERE o.user_id=u.id) orders_count
      FROM users u WHERE u.role='customer' AND u.email LIKE '%@phone.local' ORDER BY u.id DESC`));
  }catch(e){next(e);}
});
app.patch('/api/admin/clients/:id',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    const status=req.body.blocked?'blocked':'approved';
    const r=await run(`UPDATE users SET status=? WHERE id=? AND role='customer'`,[status,Number(req.params.id)]);
    if(!r.changes)return res.status(404).json({error:'Клиент не найден.'});
    res.json({ok:true});
  }catch(e){next(e);}
});
app.post('/api/admin/clients/:id/password',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    const password=String(req.body.password||'');
    if(password.length<6||password.length>100)return res.status(400).json({error:'Пароль должен быть от 6 символов.'});
    const hash=await bcrypt.hash(password,10);
    const r=await run(`UPDATE users SET password_hash=? WHERE id=? AND role='customer'`,[hash,Number(req.params.id)]);
    if(!r.changes)return res.status(404).json({error:'Клиент не найден.'});
    res.json({ok:true});
  }catch(e){next(e);}
});

app.get('/api/admin/products',requireAuth,requireAdmin,async(req,res,next)=>{
  try{res.json(await all('SELECT p.*,c.name category_name FROM products p LEFT JOIN categories c ON c.id=p.category_id ORDER BY p.id DESC'));}catch(e){next(e);}
});
app.post('/api/admin/products',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    const b=req.body,name=clean(b.name),price=Number(b.price),stock=Number(b.stock),minQty=Number(b.minQty);
    if(!name||!Number.isFinite(price)||price<0||!Number.isInteger(stock)||stock<0||!Number.isInteger(minQty)||minQty<1)return res.status(400).json({error:'Проверьте название, цену, остаток и минимум заказа.'});
    const r=await run(`INSERT INTO products(name,sku,description,category_id,price,unit,min_qty,stock,image)
      VALUES(?,?,?,?,?,?,?,?,?)`,[name,clean(b.sku)||null,clean(b.description),b.categoryId?Number(b.categoryId):null,money(price),clean(b.unit)||'шт.',minQty,stock,clean(b.image)]);
    res.status(201).json({id:r.id});
  }catch(e){if(String(e.message).includes('UNIQUE'))return res.status(409).json({error:'Такой артикул уже используется.'});next(e);}
});
app.put('/api/admin/products/:id',requireAuth,requireAdmin,async(req,res,next)=>{
  try{
    const b=req.body,name=clean(b.name),price=Number(b.price),stock=Number(b.stock),minQty=Number(b.minQty);
    if(!name||!Number.isFinite(price)||price<0||!Number.isInteger(stock)||stock<0||!Number.isInteger(minQty)||minQty<1)return res.status(400).json({error:'Некорректные данные товара.'});
    const r=await run(`UPDATE products SET name=?,sku=?,description=?,category_id=?,price=?,unit=?,min_qty=?,stock=?,image=?,active=? WHERE id=?`,
      [name,clean(b.sku)||null,clean(b.description),b.categoryId?Number(b.categoryId):null,money(price),clean(b.unit)||'шт.',minQty,stock,clean(b.image),b.active===false?0:1,Number(req.params.id)]);
    if(!r.changes)return res.status(404).json({error:'Товар не найден.'});res.json({ok:true});
  }catch(e){if(String(e.message).includes('UNIQUE'))return res.status(409).json({error:'Артикул уже используется.'});next(e);}
});
app.delete('/api/admin/products/:id',requireAuth,requireAdmin,async(req,res,next)=>{
  try{const r=await run('UPDATE products SET active=0 WHERE id=?',[Number(req.params.id)]);if(!r.changes)return res.status(404).json({error:'Товар не найден.'});res.json({ok:true});}catch(e){next(e);}
});
app.post('/api/admin/categories',requireAuth,requireAdmin,async(req,res,next)=>{
  try{const name=clean(req.body.name);if(!name)return res.status(400).json({error:'Введите название категории.'});const r=await run('INSERT INTO categories(name) VALUES(?)',[name]);res.status(201).json({id:r.id,name});}
  catch(e){if(String(e.message).includes('UNIQUE'))return res.status(409).json({error:'Такая категория уже есть.'});next(e);}
});
app.delete('/api/admin/categories/:id',requireAuth,requireAdmin,async(req,res,next)=>{
  try{await run('DELETE FROM categories WHERE id=?',[Number(req.params.id)]);res.json({ok:true});}catch(e){next(e);}
});
app.get('/api/admin/orders',requireAuth,requireAdmin,async(req,res,next)=>{
  try{const orders=await all(`SELECT o.*,u.company,u.email FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC`);
    for(const o of orders)o.items=await all('SELECT * FROM order_items WHERE order_id=?',[o.id]);res.json(orders);
  }catch(e){next(e);}
});
app.patch('/api/admin/orders/:id/status',requireAuth,requireAdmin,async(req,res,next)=>{
  try{const allowed=['new','processing','ready','shipped','issued','completed','cancelled'],status=clean(req.body.status);
    if(!allowed.includes(status))return res.status(400).json({error:'Недопустимый статус.'});
    const r=await run(`UPDATE orders SET status=?, issued_at=CASE WHEN ?='issued' THEN CURRENT_TIMESTAMP ELSE issued_at END WHERE id=?`,[status,status,Number(req.params.id)]);
    if(!r.changes)return res.status(404).json({error:'Заказ не найден.'});res.json({ok:true});
  }catch(e){next(e);}
});

app.get('/',(req,res)=>res.sendFile(path.join(ROOT,'index.html')));
app.get('/style.css',(req,res)=>res.sendFile(path.join(ROOT,'style.css')));
app.get('/app.js',(req,res)=>res.sendFile(path.join(ROOT,'app.js')));
app.use((err,req,res,next)=>{console.error(err);if(res.headersSent)return next(err);res.status(500).json({error:'Внутренняя ошибка сервера. Проверьте консоль.'});});

if(process.env.NODE_ENV==='production'&&(!process.env.SESSION_SECRET||process.env.SESSION_SECRET.length<32))throw Error('Set SESSION_SECRET to a random string of at least 32 characters.');
initDb().then(()=>app.listen(PORT,()=>console.log(`ОПТМАРКЕТ: http://localhost:${PORT}`))).catch(e=>{console.error('DB init failed:',e);process.exit(1);});