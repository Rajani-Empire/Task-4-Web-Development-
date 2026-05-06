require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./db');

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'secretKey';


// Root

app.get('/', (req, res) => {
  res.send("Task Manager API is running ");
});


// AUTH MIDDLEWARE

function auth(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: "No token provided" });
  }

  const token = authHeader.split(' ')[1];

  try {
    const verified = jwt.verify(token, JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}


// ADMIN MIDDLEWARE

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: "Access denied. Admins only." });
  }
  next();
}


// REGISTER

app.post('/register', async (req, res) => {
  const { username, email, password, role } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: "username, email, and password are required" });
  }

  // Check unique email & username
  db.query(
    "SELECT * FROM users WHERE email = ? OR username = ?",
    [email, username],
    async (err, results) => {
      if (err) return res.status(500).json({ error: err.message });

      if (results.length > 0) {
        const conflict = results[0].email === email ? "Email" : "Username";
        return res.status(409).json({ error: `${conflict} already exists` });
      }

      const hashed = await bcrypt.hash(password, 10);
      const userRole = role === 'admin' ? 'admin' : 'user';

      db.query(
        "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)",
        [username, email, hashed, userRole],
        (err) => {
          if (err) return res.status(500).json({ error: err.message });
          res.status(201).json({ message: "User registered ✅" });
        }
      );
    }
  );
});


// LOGIN

app.post('/login', (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: "email and password are required" });
  }

  db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
    if (err) return res.status(500).json({ error: err.message });

    if (results.length === 0) {
      return res.status(404).json({ error: "User not found" });
    }

    const user = results[0];
    const match = await bcrypt.compare(password, user.password);

    if (!match) return res.status(401).json({ error: "Wrong password" });

    const token = jwt.sign(
      { id: user.id, role: user.role, username: user.username },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      message: "Login successful ",
      token,
      user: { id: user.id, username: user.username, email: user.email, role: user.role }
    });
  });
});


// TASKS — CREATE

app.post('/tasks', auth, (req, res) => {
  const { title, description } = req.body;

  if (!title) return res.status(400).json({ error: "Title is required" });

  db.query(
    "INSERT INTO tasks (title, description, status, user_id) VALUES (?, ?, ?, ?)",
    [title, description || '', 'pending', req.user.id],
    (err, result) => {
      if (err) return res.status(500).json({ error: err.message });
      res.status(201).json({ message: "Task created ✅", taskId: result.insertId });
    }
  );
});

// TASKS — GET MY TASKS (with optional status filter)

app.get('/tasks', auth, (req, res) => {
  const { status } = req.query;

  let sql = "SELECT * FROM tasks WHERE user_id = ?";
  const params = [req.user.id];

  if (status) {
    sql += " AND status = ?";
    params.push(status);
  }

  db.query(sql, params, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});


// TASKS — GET SINGLE TASK (own only)

app.get('/tasks/:id', auth, (req, res) => {
  db.query(
    "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
    [req.params.id, req.user.id],
    (err, results) => {
      if (err) return res.status(500).json({ error: err.message });
      if (results.length === 0) return res.status(404).json({ error: "Task not found" });
      res.json(results[0]);
    }
  );
});


// TASKS — UPDATE (own only)

app.put('/tasks/:id', auth, (req, res) => {
  const { title, description, status } = req.body;

  // First verify ownership
  db.query(
    "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
    [req.params.id, req.user.id],
    (err, results) => {
      if (err) return res.status(500).json({ error: err.message });
      if (results.length === 0) return res.status(404).json({ error: "Task not found or not yours" });

      const task = results[0];
      const updatedTitle = title || task.title;
      const updatedDesc = description !== undefined ? description : task.description;
      const updatedStatus = status || task.status;

      const validStatuses = ['pending', 'in-progress', 'completed'];
      if (status && !validStatuses.includes(status)) {
        return res.status(400).json({ error: "Status must be: pending, in-progress, or completed" });
      }

      db.query(
        "UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?",
        [updatedTitle, updatedDesc, updatedStatus, req.params.id, req.user.id],
        (err) => {
          if (err) return res.status(500).json({ error: err.message });
          res.json({ message: "Task updated ✅" });
        }
      );
    }
  );
});


// TASKS — DELETE (own only)

app.delete('/tasks/:id', auth, (req, res) => {
  db.query(
    "DELETE FROM tasks WHERE id = ? AND user_id = ?",
    [req.params.id, req.user.id],
    (err, result) => {
      if (err) return res.status(500).json({ error: err.message });
      if (result.affectedRows === 0) return res.status(404).json({ error: "Task not found or not yours" });
      res.json({ message: "Task deleted ✅" });
    }
  );
});


// ADMIN — GET ALL TASKS (with optional status filter)

app.get('/admin/tasks', auth, adminOnly, (req, res) => {
  const { status } = req.query;

  let sql = `
    SELECT tasks.*, users.username, users.email 
    FROM tasks 
    JOIN users ON tasks.user_id = users.id
  `;
  const params = [];

  if (status) {
    sql += " WHERE tasks.status = ?";
    params.push(status);
  }

  db.query(sql, params, (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});


// ADMIN — DELETE ANY TASK

app.delete('/admin/tasks/:id', auth, adminOnly, (req, res) => {
  db.query(
    "DELETE FROM tasks WHERE id = ?",
    [req.params.id],
    (err, result) => {
      if (err) return res.status(500).json({ error: err.message });
      if (result.affectedRows === 0) return res.status(404).json({ error: "Task not found" });
      res.json({ message: "Task deleted by admin ✅" });
    }
  );
});

// ADMIN — GET ALL USERS

app.get('/admin/users', auth, adminOnly, (req, res) => {
  db.query(
    "SELECT id, username, email, role FROM users",
    (err, results) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(results);
    }
  );
});


// PROFILE — GET OWN PROFILE

app.get('/profile', auth, (req, res) => {
  db.query(
    "SELECT id, username, email, role FROM users WHERE id = ?",
    [req.user.id],
    (err, results) => {
      if (err) return res.status(500).json({ error: err.message });
      if (results.length === 0) return res.status(404).json({ error: "User not found" });
      res.json(results[0]);
    }
  );
});


// GLOBAL ERROR HANDLER

app.use((err, req, res, next) => {
  console.error("Unhandled Error:", err);
  res.status(500).json({ error: "Internal server error" });
});


// START SERVER

app.listen(3000, () => {
  console.log("Server running on port 3000 ");
});