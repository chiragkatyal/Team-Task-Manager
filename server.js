const http = require("node:http");
const { DatabaseSync } = require("node:sqlite");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const envPath = path.join(__dirname, ".env");
if (fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
    const [key, ...valueParts] = trimmed.split("=");
    if (!process.env[key]) process.env[key] = valueParts.join("=").trim();
  }
}

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || "dev-secret-change-me";
const DATABASE_PATH = process.env.DATABASE_PATH || path.join(__dirname, "data", "team-task-manager.db");
const PUBLIC_DIR = path.join(__dirname, "public");

fs.mkdirSync(path.dirname(DATABASE_PATH), { recursive: true });
const db = new DatabaseSync(DATABASE_PATH);
db.exec("PRAGMA foreign_keys = ON");

function nowIso() {
  return new Date().toISOString();
}

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body)
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > 1_000_000) {
        reject(new Error("Request body is too large."));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
  });
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.pbkdf2Sync(password, salt, 120000, 32, "sha256").toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, expected] = String(stored).split(":");
  const actual = hashPassword(password, salt).split(":")[1];
  return crypto.timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
}

function issueToken(userId) {
  const raw = crypto.randomBytes(32).toString("hex");
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(raw).digest("hex");
  const token = `${raw}.${signature}`;
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  db.prepare("INSERT INTO sessions (user_id, token_hash, created_at) VALUES (?, ?, ?)").run(userId, tokenHash, nowIso());
  return token;
}

function assertToken(token) {
  const [raw, signature] = String(token || "").split(".");
  if (!raw || !signature) return false;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(raw).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}

function getAuth(req) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!assertToken(token)) return null;
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  return db.prepare(`
    SELECT u.id, u.name, u.email, u.role
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(tokenHash) || null;
}

function requireAuth(req, res) {
  const user = getAuth(req);
  if (!user) {
    json(res, 401, { error: "Authentication required." });
    return null;
  }
  return user;
}

function requireAdmin(user, res) {
  if (user.role !== "admin") {
    json(res, 403, { error: "Admin access required." });
    return false;
  }
  return true;
}

function normalizeRole(role) {
  return String(role || "member").toLowerCase() === "admin" ? "admin" : "member";
}

function validateText(value, field, min = 1, max = 120) {
  const text = String(value || "").trim();
  if (text.length < min || text.length > max) {
    throw new Error(`${field} must be ${min}-${max} characters.`);
  }
  return text;
}

function canAccessProject(user, projectId) {
  if (user.role === "admin") return true;
  return Boolean(db.prepare("SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?").get(projectId, user.id));
}

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'member')),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      owner_id INTEGER NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS project_members (
      project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY(project_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      assignee_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      status TEXT NOT NULL CHECK(status IN ('todo', 'in_progress', 'done')),
      due_date TEXT,
      created_by INTEGER NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL
    );
  `);
}

function seedDemo() {
  const count = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  if (count > 0) return;

  const adminHash = hashPassword("admin123");
  const memberHash = hashPassword("member123");
  const created = nowIso();
  const admin = db.prepare("INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
    .run("Project Admin", "admin@example.com", adminHash, "admin", created).lastInsertRowid;
  const member = db.prepare("INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
    .run("Team Member", "member@example.com", memberHash, "member", created).lastInsertRowid;
  const project = db.prepare("INSERT INTO projects (name, description, owner_id, created_at) VALUES (?, ?, ?, ?)")
    .run("Launch Website", "Prepare design, content, QA, and deployment for the marketing launch.", admin, created).lastInsertRowid;
  db.prepare("INSERT INTO project_members (project_id, user_id) VALUES (?, ?)").run(project, admin);
  db.prepare("INSERT INTO project_members (project_id, user_id) VALUES (?, ?)").run(project, member);
  const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
  const nextWeek = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
  db.prepare("INSERT INTO tasks (project_id, title, description, assignee_id, status, due_date, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .run(project, "Create dashboard wireframe", "Sketch the first pass of the dashboard and task board.", member, "in_progress", nextWeek, admin, created);
  db.prepare("INSERT INTO tasks (project_id, title, description, assignee_id, status, due_date, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .run(project, "Confirm deployment checklist", "Review Railway variables, database path, and demo credentials.", admin, "todo", yesterday, admin, created);
}

function rowsForUser(user) {
  const accessJoin = user.role === "admin" ? "" : "JOIN project_members access ON access.project_id = p.id AND access.user_id = ?";
  const args = user.role === "admin" ? [] : [user.id];
  return db.prepare(`
    SELECT p.*,
      u.name AS owner_name,
      COUNT(DISTINCT pm.user_id) AS member_count,
      COUNT(DISTINCT t.id) AS task_count
    FROM projects p
    JOIN users u ON u.id = p.owner_id
    LEFT JOIN project_members pm ON pm.project_id = p.id
    LEFT JOIN tasks t ON t.project_id = p.id
    ${accessJoin}
    GROUP BY p.id
    ORDER BY p.created_at DESC
  `).all(...args);
}

async function handleApi(req, res, route, method) {
  try {
    if (route === "/api/health") return json(res, 200, { ok: true });

    if (route === "/api/auth/signup" && method === "POST") {
      const body = await readJson(req);
      const name = validateText(body.name, "Name", 2, 80);
      const email = validateText(body.email, "Email", 5, 120).toLowerCase();
      const password = validateText(body.password, "Password", 6, 120);
      const role = normalizeRole(body.role);
      const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
      if (existing) return json(res, 409, { error: "Email already exists." });
      const userId = db.prepare("INSERT INTO users (name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
        .run(name, email, hashPassword(password), role, nowIso()).lastInsertRowid;
      const token = issueToken(userId);
      return json(res, 201, { token, user: { id: userId, name, email, role } });
    }

    if (route === "/api/auth/login" && method === "POST") {
      const body = await readJson(req);
      const email = validateText(body.email, "Email", 5, 120).toLowerCase();
      const password = validateText(body.password, "Password", 1, 120);
      const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
      if (!user || !verifyPassword(password, user.password_hash)) {
        return json(res, 401, { error: "Invalid email or password." });
      }
      const token = issueToken(user.id);
      return json(res, 200, { token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
    }

    const user = requireAuth(req, res);
    if (!user) return;

    if (route === "/api/auth/me" && method === "GET") {
      return json(res, 200, { user });
    }

    if (route === "/api/auth/logout" && method === "POST") {
      const token = (req.headers.authorization || "").slice(7);
      const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
      db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
      return json(res, 200, { ok: true });
    }

    if (route === "/api/users" && method === "GET") {
      return json(res, 200, {
        users: db.prepare("SELECT id, name, email, role, created_at FROM users ORDER BY name").all()
      });
    }

    if (route === "/api/dashboard" && method === "GET") {
      const visibility = user.role === "admin" ? "" : "JOIN project_members x ON x.project_id = t.project_id AND x.user_id = ?";
      const args = user.role === "admin" ? [] : [user.id];
      const stats = db.prepare(`
        SELECT
          COUNT(*) AS total,
          SUM(status = 'todo') AS todo,
          SUM(status = 'in_progress') AS in_progress,
          SUM(status = 'done') AS done,
          SUM(status != 'done' AND due_date IS NOT NULL AND due_date < date('now')) AS overdue
        FROM tasks t
        ${visibility}
      `).get(...args);
      return json(res, 200, { stats, projects: rowsForUser(user) });
    }

    if (route === "/api/projects" && method === "GET") {
      return json(res, 200, { projects: rowsForUser(user) });
    }

    if (route === "/api/projects" && method === "POST") {
      if (!requireAdmin(user, res)) return;
      const body = await readJson(req);
      const name = validateText(body.name, "Project name", 2, 100);
      const description = String(body.description || "").trim().slice(0, 500);
      const result = db.prepare("INSERT INTO projects (name, description, owner_id, created_at) VALUES (?, ?, ?, ?)")
        .run(name, description, user.id, nowIso());
      db.prepare("INSERT INTO project_members (project_id, user_id) VALUES (?, ?)").run(result.lastInsertRowid, user.id);
      return json(res, 201, { project: db.prepare("SELECT * FROM projects WHERE id = ?").get(result.lastInsertRowid) });
    }

    const projectMatch = route.match(/^\/api\/projects\/(\d+)$/);
    if (projectMatch && method === "GET") {
      const projectId = Number(projectMatch[1]);
      if (!canAccessProject(user, projectId)) return json(res, 403, { error: "Project access denied." });
      const project = db.prepare("SELECT * FROM projects WHERE id = ?").get(projectId);
      if (!project) return json(res, 404, { error: "Project not found." });
      const members = db.prepare(`
        SELECT u.id, u.name, u.email, u.role
        FROM project_members pm JOIN users u ON u.id = pm.user_id
        WHERE pm.project_id = ?
        ORDER BY u.name
      `).all(projectId);
      const tasks = db.prepare(`
        SELECT t.*, u.name AS assignee_name, c.name AS creator_name
        FROM tasks t
        LEFT JOIN users u ON u.id = t.assignee_id
        JOIN users c ON c.id = t.created_by
        WHERE t.project_id = ?
        ORDER BY CASE t.status WHEN 'todo' THEN 1 WHEN 'in_progress' THEN 2 ELSE 3 END, t.due_date
      `).all(projectId);
      return json(res, 200, { project, members, tasks });
    }

    const memberMatch = route.match(/^\/api\/projects\/(\d+)\/members$/);
    if (memberMatch && method === "POST") {
      if (!requireAdmin(user, res)) return;
      const projectId = Number(memberMatch[1]);
      const body = await readJson(req);
      const userId = Number(body.userId);
      if (!db.prepare("SELECT id FROM projects WHERE id = ?").get(projectId)) return json(res, 404, { error: "Project not found." });
      if (!db.prepare("SELECT id FROM users WHERE id = ?").get(userId)) return json(res, 404, { error: "User not found." });
      db.prepare("INSERT OR IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)").run(projectId, userId);
      return json(res, 201, { ok: true });
    }

    const taskCollectionMatch = route.match(/^\/api\/projects\/(\d+)\/tasks$/);
    if (taskCollectionMatch && method === "POST") {
      if (!requireAdmin(user, res)) return;
      const projectId = Number(taskCollectionMatch[1]);
      if (!db.prepare("SELECT id FROM projects WHERE id = ?").get(projectId)) return json(res, 404, { error: "Project not found." });
      const body = await readJson(req);
      const title = validateText(body.title, "Task title", 2, 120);
      const description = String(body.description || "").trim().slice(0, 800);
      const assigneeId = body.assigneeId ? Number(body.assigneeId) : null;
      const dueDate = body.dueDate || null;
      if (assigneeId && !db.prepare("SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?").get(projectId, assigneeId)) {
        return json(res, 400, { error: "Assignee must be a project member." });
      }
      const result = db.prepare(`
        INSERT INTO tasks (project_id, title, description, assignee_id, status, due_date, created_by, created_at)
        VALUES (?, ?, ?, ?, 'todo', ?, ?, ?)
      `).run(projectId, title, description, assigneeId, dueDate, user.id, nowIso());
      return json(res, 201, { task: db.prepare("SELECT * FROM tasks WHERE id = ?").get(result.lastInsertRowid) });
    }

    const taskMatch = route.match(/^\/api\/tasks\/(\d+)$/);
    if (taskMatch && method === "PATCH") {
      const taskId = Number(taskMatch[1]);
      const task = db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId);
      if (!task) return json(res, 404, { error: "Task not found." });
      if (!canAccessProject(user, task.project_id)) return json(res, 403, { error: "Task access denied." });
      const body = await readJson(req);
      const status = ["todo", "in_progress", "done"].includes(body.status) ? body.status : task.status;
      const title = user.role === "admin" && body.title !== undefined ? validateText(body.title, "Task title", 2, 120) : task.title;
      const description = user.role === "admin" && body.description !== undefined ? String(body.description || "").trim().slice(0, 800) : task.description;
      const dueDate = user.role === "admin" && body.dueDate !== undefined ? body.dueDate || null : task.due_date;
      const assigneeId = user.role === "admin" && body.assigneeId !== undefined ? (body.assigneeId ? Number(body.assigneeId) : null) : task.assignee_id;
      if (assigneeId && !db.prepare("SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ?").get(task.project_id, assigneeId)) {
        return json(res, 400, { error: "Assignee must be a project member." });
      }
      db.prepare("UPDATE tasks SET title = ?, description = ?, assignee_id = ?, status = ?, due_date = ? WHERE id = ?")
        .run(title, description, assigneeId, status, dueDate, taskId);
      return json(res, 200, { task: db.prepare("SELECT * FROM tasks WHERE id = ?").get(taskId) });
    }

    json(res, 404, { error: "API route not found." });
  } catch (error) {
    json(res, 400, { error: error.message || "Request failed." });
  }
}

function serveStatic(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const requested = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
  const filePath = path.normalize(path.join(PUBLIC_DIR, requested));
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }
  const target = fs.existsSync(filePath) ? filePath : path.join(PUBLIC_DIR, "index.html");
  const ext = path.extname(target);
  const types = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml"
  };
  res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream" });
  fs.createReadStream(target).pipe(res);
}

initDb();
seedDemo();

if (process.argv.includes("--seed")) {
  console.log("Demo data is ready.");
  process.exit(0);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  if (url.pathname.startsWith("/api/")) {
    handleApi(req, res, url.pathname, req.method);
  } else {
    serveStatic(req, res);
  }
});

server.listen(PORT, () => {
  console.log(`Team Task Manager running on http://localhost:${PORT}`);
});
