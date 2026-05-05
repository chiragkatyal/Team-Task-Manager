# Team Task Manager

A full-stack web app for creating projects, assigning tasks, tracking delivery status, and enforcing role-based access for admins and members.

## Features

- Signup and login with password hashing and token sessions
- Admin/member roles
- Project creation and project team membership
- Task creation, assignment, due dates, and status tracking
- Dashboard counts for total, to-do, in-progress, done, and overdue tasks
- REST API backed by SQLite
- Railway-ready start command and environment variables

## Tech Stack

- Backend: Node.js HTTP server
- Database: SQLite using Node's built-in `node:sqlite` module
- Frontend: HTML, CSS, and vanilla JavaScript single-page app
- Deployment: Railway

## Demo Accounts

The app seeds demo data automatically when the database is empty.

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@example.com` | `admin123` |
| Member | `member@example.com` | `member123` |

## Run Locally

```bash
npm start
```

Open `http://localhost:3000`.

For development with auto-restart:

```bash
npm run dev
```

Run the smoke test in another terminal while the app is running:

```bash
npm run smoke
```

## Environment Variables

Create a `.env` file locally or set these in Railway:

```bash
PORT=3000
SESSION_SECRET=replace-with-a-long-random-secret
DATABASE_PATH=./data/team-task-manager.db
```

`PORT` is set by Railway automatically. `SESSION_SECRET` should be added manually for production.

## REST API

| Method | Route | Access | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/signup` | Public | Create a user |
| `POST` | `/api/auth/login` | Public | Login and receive a token |
| `GET` | `/api/auth/me` | Authenticated | Get current user |
| `POST` | `/api/auth/logout` | Authenticated | End current session |
| `GET` | `/api/dashboard` | Authenticated | Get dashboard stats and visible projects |
| `GET` | `/api/users` | Authenticated | List users for team assignment |
| `GET` | `/api/projects` | Authenticated | List visible projects |
| `POST` | `/api/projects` | Admin | Create a project |
| `GET` | `/api/projects/:id` | Project member/Admin | Get project detail, team, and tasks |
| `POST` | `/api/projects/:id/members` | Admin | Add a user to a project |
| `POST` | `/api/projects/:id/tasks` | Admin | Create a task |
| `PATCH` | `/api/tasks/:id` | Project member/Admin | Update task status; admins can also edit task fields |

## Railway Deployment

1. Push this project to GitHub.
2. In Railway, choose **New Project** and deploy from the GitHub repository.
3. Add `SESSION_SECRET` in Railway variables.
4. Railway will run `npm start` using `railway.json`.
5. Open the generated Railway URL and test the demo accounts.

## Submission Checklist

- Live Railway URL
- GitHub repository URL
- README with setup, API, and demo credentials
- 2-5 minute demo video covering login, admin project/task flow, member status update, and dashboard
