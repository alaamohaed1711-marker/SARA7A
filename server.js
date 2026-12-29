const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'sara7a_super_secret_key_2026';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const db = new sqlite3.Database('./sara7a.db', (err) => {
    if (err) console.error(err.message);
    console.log('Connected to SQLite database.');
});

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        receiver_username TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
});

app.post('/api/register', async (req, res) => {
    const { name, username, password } = req.body;
    if (!name || !username || !password) {
        return res.status(400).json({ error: 'كل الحقول مطلوبة' });
    }

    const cleanUsername = username.toLowerCase().trim().replace(/\s+/g, '');
    const hashedPassword = await bcrypt.hash(password, 10);

    db.run(
        `INSERT INTO users (name, username, password) VALUES (?, ?, ?)`,
        [name, cleanUsername, hashedPassword],
        function (err) {
            if (err) {
                return res.status(400).json({ error: 'اسم المستخدم ده موجود بالفعل، جرب اسم تاني' });
            }
            const token = jwt.sign({ id: this.lastID, username: cleanUsername, name }, SECRET_KEY);
            res.json({ message: 'تم إنشاء الحساب بنجاح', token, username: cleanUsername });
        }
    );
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    const cleanUsername = username.toLowerCase().trim();

    db.get(`SELECT * FROM users WHERE username = ?`, [cleanUsername], async (err, user) => {
        if (!user) return res.status(400).json({ error: 'اسم المستخدم أو كلمة المرور غلط' });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: 'اسم المستخدم أو كلمة المرور غلط' });

        const token = jwt.sign({ id: user.id, username: user.username, name: user.name }, SECRET_KEY);
        res.json({ message: 'تم تسجيل الدخول', token, username: user.username });
    });
});

function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

app.get('/api/my-messages', authenticateToken, (req, res) => {
    db.all(
        `SELECT id, content, created_at FROM messages WHERE receiver_username = ? ORDER BY created_at DESC`,
        [req.user.username],
        (err, rows) => {
            if (err) return res.status(500).json({ error: 'حصل خطأ في السيرفر' });
            res.json({ user: req.user, messages: rows });
        }
    );
});

app.delete('/api/messages/:id', authenticateToken, (req, res) => {
    db.run(
        `DELETE FROM messages WHERE id = ? AND receiver_username = ?`,
        [req.params.id, req.user.username],
        function (err) {
            if (err) return res.status(500).json({ error: 'فشل الحذف' });
            res.json({ message: 'تم حذف الرسالة' });
        }
    );
});

app.get('/api/user/:username', (req, res) => {
    db.get(`SELECT name, username FROM users WHERE username = ?`, [req.params.username], (err, user) => {
        if (!user) return res.status(404).json({ error: 'المستخدم غير موجود' });
        res.json(user);
    });
});

app.post('/api/send/:username', (req, res) => {
    const { content } = req.body;
    const receiver = req.params.username;

    if (!content || content.trim() === '') {
        return res.status(400).json({ error: 'اكتب رسالتك الأول!' });
    }

    db.get(`SELECT username FROM users WHERE username = ?`, [receiver], (err, user) => {
        if (!user) return res.status(404).json({ error: 'المستخدم غير موجود' });

        db.run(
            `INSERT INTO messages (receiver_username, content) VALUES (?, ?)`,
            [receiver, content.trim()],
            function (err) {
                if (err) return res.status(500).json({ error: 'حصل خطأ أثناء الإرسال' });
                res.json({ message: 'تم إرسال رسالتك المجهولة بنجاح! 💌' });
            }
        );
    }); 
});

app.get('/u/:username', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'send.html'));
});

app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});
