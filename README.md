# GridWatch GH — Community Power Outage Log & Backup Planner

## Project Overview
GridWatch GH is a community-driven web application designed to help households, students, and small businesses in Ghana track unplanned power outages ("dumsor"), monitor voltage fluctuations, confirm local status reports, and plan work or study around electricity patterns.

The platform includes a multi-page **HTML, CSS, and JavaScript** frontend connected to a **Node.js, Express, and PostgreSQL** REST API with custom JWT-style token authentication (`crypto` module) and role-based access control.

---

## Deployment Links
* **Frontend (GitHub Pages):** `https://deathjump.github.io/GridWatch-Frontend/`
* **Backend API (Render):** `https://gridwatch-backend-24i0.onrender.com`
* **Frontend Repository:** `https://github.com/deathjump/GridWatch-Frontend`
* **Backend Repository:** `https://github.com/deathjump/GridWatch-Backend`

---

## Login Details
* **Admin Account:** `admin@gridwatch.gh` | **Password:** `admin123`
* **Regular User Account:** Register a new account via the **Log In → Register** tab on `login.html`.

---

## Feature Checklist

### 1. Accounts & Location Profiles (15 Marks)
- [x] User registration and login (`login.html`, `POST /api/auth/register`, `POST /api/auth/login`)
- [x] Set city/suburb/neighborhood (e.g., East Legon, Madina, Kumasi) and preferred backup setup (inverter, solar, power bank/UPS, generator, none)
- [x] Edit profile details (`profile.html`, `PUT /api/users/me`)
- [x] View personal submitted reports and bookmarked guides on the profile page

### 2. Outage & Power Status Feed (15 Marks)
- [x] Post live power status reports with Area/Neighborhood, Status (`Power On`, `Outage`, `Low Voltage`), estimated duration, notes, and timestamp
- [x] Search reports by keyword (neighborhood, notes, or reporter)
- [x] Filter reports by area, status, and recency (Last 1h / 6h / 24h)
- [x] Persistent storage in PostgreSQL via Express REST API

### 3. Community Advisories, Tips & Verification (15 Marks)
- [x] Confirm/upvote recent reports in the feed (`POST /api/reports/:id/confirm`)
- [x] Safety & Energy-Saving Tips section (`tips.html`) with search, category filtering, and per-user bookmarks (`POST /api/tips/:id/bookmark`)
- [x] Summary of recent reports for the user's chosen neighborhood on the homepage and Area Summary explorer (`areas.html`)

### 4. Admin Moderation & Insights (15 Marks)
- [x] Admin-only panel (`admin.html`) protected by backend role-checking middleware (`requireAdmin`)
- [x] Verify/unverify or remove false/spam outage reports (`PATCH /api/admin/reports/:id/verify`, `DELETE /api/admin/reports/:id`)
- [x] Publish, edit, and delete official safety advisories (`POST/PUT/DELETE /api/admin/advisories`)
- [x] Platform metrics dashboard showing total reports, active outage areas, registered users, and verified reports (`GET /api/admin/metrics`)

---

## Installation Instructions (Run Locally)

### Prerequisites
* Node.js (v18+ recommended)
* A PostgreSQL database (local or cloud, e.g., Render / Neon / Supabase)
* VS Code with the Live Server extension (or any static file server)

### 1. Backend Setup
```bash
git clone [https://github.com/](https://github.com/)<your-username>/<backend-repo>.git
cd <backend-repo>
npm install
```

Create a `.env file` in the backend repo

- Paste this in and edit with your specific database url and jwt secret 
- DATABASE_URL = postgresql://<user>:<password>@<host>:5432/<database>
- JWT_SECRET = <your_long_random_secret_string>
- PORT = 3000

Run `npm start` in terminal

### 2. Frontend Setup
```bash
git clone [https://github.com/](https://github.com/)<your-username>/<frontend-repo>.git
cd <frontend-repo>

Open app.js and verify that API_BASE_URL points to your backend(local)
const API_BASE_URL = "http://localhost:3000/api";
Open index.html using live server
```

---

## AI Accountability and Attribution Log

- Gemini
Scaffolding multi-page HTML/CSS layout, single-file app.js API integration, Express + PostgreSQL server.js endpoints

- What I did Myself
Configured my PostgreSQL DATABASE_URL, added JWT_SECRET in .env and Render, updated API_BASE_URL for local/Render deployment, removed demo data while keeping the admin account, and tested all endpoints end-to-end

- Personal Reflection
I had a bug where I could not connect my local frontend to my render backend. The issue was not adding my api route to my url, where the fix was to add the /api to the url. I also decided to split the monolithic index.html file into different files for easy reading and debugging.