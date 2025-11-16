import express from "express";
import cookieParser from "cookie-parser";
import session from "express-session";
import path from "path";
import { fileURLToPath } from "url";
import multer from "multer";
import { BlobServiceClient } from "@azure/storage-blob";
import bcrypt from "bcryptjs";
import sql from "mssql";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// ----- basic express setup -----
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// ----- config from environment -----
// NOTE: you set default to "student.ie.edu" so only student accounts work
const allowedDomain = (process.env.ALLOWED_EMAIL_DOMAIN || "student.ie.edu").toLowerCase();
const maxFileBytes = Number(process.env.MAX_FILE_BYTES || 10 * 1024 * 1024); // 10 MB
const storageConnStr = process.env.STORAGE_CONNECTION_STRING;
const notesContainerName = process.env.NOTES_CONTAINER_NAME || "notes";

// ----- SQL database connection -----
const sqlConnectionString = process.env.SQL_CONNECTION_STRING || null;

let sqlPool = null;

async function getSqlPool() {
  // If there is no connection string (for example local dev), return null
  if (!sqlConnectionString) return null;

  // Reuse the same pool if it was already created
  if (sqlPool) return sqlPool;

  // Create a new pool and connect
  sqlPool = await sql.connect(sqlConnectionString);
  return sqlPool;
}

// Helper: ensure a user row exists in Users table, return its id
async function getOrCreateUserId(email) {
  if (!email) return null;

  const pool = await getSqlPool();
  if (!pool) {
    console.log("No SQL connection; cannot get/create user");
    return null;
  }

  // 1) Try to find existing user
  const existing = await pool
    .request()
    .input("email", sql.NVarChar(200), email)
    .query("SELECT id FROM Users WHERE email = @email;");

  if (existing.recordset.length > 0) {
    return existing.recordset[0].id;
  }

  // 2) If not found, insert and return new id
  const inserted = await pool
    .request()
    .input("email", sql.NVarChar(200), email)
    .query("INSERT INTO Users (email) OUTPUT inserted.id VALUES (@email);");

  return inserted.recordset[0].id;
}

// ----- session (login) setup -----
app.use(
  session({
    secret: process.env.SESSION_SECRET || "dev-session-secret-change-this",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: false, // ok for this project; would be true behind HTTPS in production
      maxAge: 1000 * 60 * 60 * 8 // 8 hours
    }
  })
);

// ----- blob storage client -----
let blobServiceClient = null;
function getBlobServiceClient() {
  if (!storageConnStr) return null;
  if (!blobServiceClient) {
    blobServiceClient = BlobServiceClient.fromConnectionString(storageConnStr);
  }
  return blobServiceClient;
}

// upload config
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: maxFileBytes }
});

const allowedSubjects = ["math", "physics"];
const allowedProfessors = ["Alvaro", "Montero"];

// ----- helpers + middlewares -----
function getCurrentUser(req) {
  return req.session?.user || null;
}

function requireAuth(req, res, next) {
  const user = getCurrentUser(req);
  if (!user) return res.redirect("/login");
  req.user = user;
  next();
}

function requireIeEmail(req, res, next) {
  const user = getCurrentUser(req);
  if (!user) return res.redirect("/login");

  const email = String(user.email || "").toLowerCase();
  // only require that it ends with the domain, no extra "@"
  if (!email.endsWith(allowedDomain)) {
    return res.status(403).render("forbidden", {
      email,
      allowedDomain
    });
  }
  req.user = { ...user, email };
  next();
}

// ----- auth routes -----
// registration page
app.get("/register", (req, res) => {
  if (getCurrentUser(req)) return res.redirect("/");
  res.render("register", { error: null });
});

// handle registration (SQL-backed)
app.post("/register", async (req, res) => {
  try {
    const { email, password } = req.body;
    const normalizedEmail = String(email || "").trim().toLowerCase();

    if (!normalizedEmail || !password) {
      return res.status(400).render("register", {
        error: "Email and password are required"
      });
    }

    if (!normalizedEmail.endsWith(allowedDomain)) {
      return res.status(400).render("register", {
        error: `Email must end with ${allowedDomain}`
      });
    }

    if (password.length < 6) {
      return res.status(400).render("register", {
        error: "Password must be at least 6 characters"
      });
    }

    const pool = await getSqlPool();
    if (!pool) {
      return res.status(500).render("register", {
        error: "Database is not configured, please try again later."
      });
    }

    // Check if user already exists
    const existing = await pool
      .request()
      .input("email", sql.NVarChar(200), normalizedEmail)
      .query(`
        SELECT id, password_hash
        FROM Users
        WHERE email = @email;
      `);

    if (existing.recordset.length > 0 && existing.recordset[0].password_hash) {
      // user already registered with a password
      return res.status(400).render("register", {
        error: "User already exists, please log in"
      });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    if (existing.recordset.length > 0) {
      // There is a row (maybe created earlier by getOrCreateUserId), update it
      await pool
        .request()
        .input("email", sql.NVarChar(200), normalizedEmail)
        .input("password_hash", sql.NVarChar(200), passwordHash)
        .query(`
          UPDATE Users
          SET password_hash = @password_hash
          WHERE email = @email;
        `);
    } else {
      // No row yet, create it
      await pool
        .request()
        .input("email", sql.NVarChar(200), normalizedEmail)
        .input("password_hash", sql.NVarChar(200), passwordHash)
        .query(`
          INSERT INTO Users (email, password_hash)
          VALUES (@email, @password_hash);
        `);
    }

    // Put user in session
    req.session.user = { email: normalizedEmail };
    return res.redirect("/");
  } catch (err) {
    console.error("register error:", err);
    return res
      .status(500)
      .render("register", { error: "Registration failed, please try again." });
  }
});

// login page
app.get("/login", (req, res) => {
  if (getCurrentUser(req)) return res.redirect("/");
  res.render("login", { error: null });
});

// handle login (SQL-backed)
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const normalizedEmail = String(email || "").trim().toLowerCase();

    if (!normalizedEmail || !password) {
      return res.status(400).render("login", {
        error: "Email and password are required"
      });
    }

    const pool = await getSqlPool();
    if (!pool) {
      return res.status(500).render("login", {
        error: "Database is not configured, please try again later."
      });
    }

    const result = await pool
      .request()
      .input("email", sql.NVarChar(200), normalizedEmail)
      .query(`
        SELECT id, email, password_hash
        FROM Users
        WHERE email = @email;
      `);

    if (result.recordset.length === 0) {
      return res.status(400).render("login", {
        error: "Invalid email or password"
      });
    }

    const userRow = result.recordset[0];

    if (!userRow.password_hash) {
      // User exists but no password set
      return res.status(400).render("login", {
        error: "Invalid email or password"
      });
    }

    const ok = await bcrypt.compare(password, userRow.password_hash);
    if (!ok) {
      return res.status(400).render("login", {
        error: "Invalid email or password"
      });
    }

    // Success: set session user
    req.session.user = { email: normalizedEmail };
    return res.redirect("/");
  } catch (err) {
    console.error("login error:", err);
    return res
      .status(500)
      .render("login", { error: "Login failed, please try again." });
  }
});

// logout
app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/login");
  });
});

// ----- core pages -----
app.get("/", requireAuth, requireIeEmail, (req, res) => {
  res.render("home", { email: req.user.email });
});

app.get("/upload", requireAuth, requireIeEmail, (req, res) => {
  res.render("upload", { email: req.user.email });
});

// browse notes page
app.get("/browse", requireAuth, requireIeEmail, async (req, res) => {
  const subject = req.query.subject || "";
  const professor = req.query.professor || "";

  // only accept valid values
  const selectedSubject = allowedSubjects.includes(subject) ? subject : "";
  const selectedProfessor = allowedProfessors.includes(professor)
    ? professor
    : "";

  let notes = [];

  try {
    const pool = await getSqlPool();
    if (pool && selectedSubject && selectedProfessor) {
      const result = await pool
        .request()
        .input("subject", sql.NVarChar(50), selectedSubject)
        .input("professor", sql.NVarChar(100), selectedProfessor)
        .query(`
          SELECT
            n.id,
            n.subject,
            n.professor,
            n.title,
            n.blob_path,
            n.uploader_email,
            n.uploaded_at,
            u.email AS user_email,
            AVG(CAST(r.rating AS FLOAT)) AS avg_rating,
            COUNT(r.rating) AS rating_count
          FROM notes n
          LEFT JOIN Users u ON n.user_id = u.id
          LEFT JOIN NoteRatings r ON r.note_id = n.id
          WHERE n.subject = @subject AND n.professor = @professor
          GROUP BY
            n.id,
            n.subject,
            n.professor,
            n.title,
            n.blob_path,
            n.uploader_email,
            n.uploaded_at,
            u.email
          ORDER BY
            AVG(CAST(r.rating AS FLOAT)) DESC,
            COUNT(r.rating) DESC,
            n.uploaded_at DESC;
        `);

      notes = result.recordset;
    }
  } catch (err) {
    console.error("browse error:", err);
  }

  res.render("browse", {
    email: req.user.email,
    subjects: allowedSubjects,
    professors: allowedProfessors,
    selectedSubject,
    selectedProfessor,
    notes
  });
});

// download a single note by id
app.get("/download/:id", requireAuth, requireIeEmail, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).send("Invalid note id");
    }

    const pool = await getSqlPool();
    if (!pool) {
      return res
        .status(500)
        .send("Database is not configured (no SQL_CONNECTION_STRING).");
    }

    const result = await pool
      .request()
      .input("id", sql.Int, id)
      .query(`
        SELECT TOP 1 title, blob_path
        FROM notes
        WHERE id = @id;
      `);

    if (result.recordset.length === 0) {
      return res.status(404).send("Note not found.");
    }

    const note = result.recordset[0];

    const blobClient = getBlobServiceClient();
    if (!blobClient) {
      return res
        .status(500)
        .send("Storage is not configured (no STORAGE_CONNECTION_STRING).");
    }

    const containerClient = blobClient.getContainerClient(notesContainerName);
    const blockBlobClient = containerClient.getBlockBlobClient(note.blob_path);

    const downloadResponse = await blockBlobClient.download();

    const rawTitle = note.title || "notes";
    const safeBase =
      rawTitle
        .trim()
        .substring(0, 100)
        .replace(/[^a-z0-9_\- ]/gi, "_") || "notes";
    const fileName = `${safeBase}.pdf`;

    res.setHeader(
      "Content-Type",
      downloadResponse.contentType || "application/octet-stream"
    );
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${fileName}"`
    );

    downloadResponse.readableStreamBody.pipe(res);
  } catch (err) {
    console.error("download error:", err);
    res.status(500).send("Download failed.");
  }
});

// rate a note (1-5)
app.post("/rate", requireAuth, requireIeEmail, async (req, res) => {
  try {
    const { note_id, rating, subject, professor } = req.body;

    const noteIdNum = Number(note_id);
    const ratingNum = Number(rating);

    if (!Number.isInteger(noteIdNum) || noteIdNum <= 0) {
      return res.status(400).send("Invalid note id");
    }
    if (!Number.isInteger(ratingNum) || ratingNum < 1 || ratingNum > 5) {
      return res.status(400).send("Invalid rating");
    }

    const pool = await getSqlPool();
    if (!pool) {
      return res.status(500).send("Database is not configured.");
    }

    const email = req.user.email;
    const userId = await getOrCreateUserId(email);

    await pool
      .request()
      .input("user_id", sql.Int, userId)
      .input("note_id", sql.Int, noteIdNum)
      .input("rating", sql.Int, ratingNum)
      .query(`
        IF EXISTS (SELECT 1 FROM NoteRatings WHERE user_id = @user_id AND note_id = @note_id)
        BEGIN
          UPDATE NoteRatings
          SET rating = @rating,
              updated_at = SYSDATETIME()
          WHERE user_id = @user_id AND note_id = @note_id;
        END
        ELSE
        BEGIN
          INSERT INTO NoteRatings (user_id, note_id, rating, created_at)
          VALUES (@user_id, @note_id, @rating, SYSDATETIME());
        END
      `);

    // After rating, go back to browse with the same filters
    const redirectSubject = allowedSubjects.includes(subject) ? subject : "";
    const redirectProfessor = allowedProfessors.includes(professor)
      ? professor
      : "";

    if (redirectSubject && redirectProfessor) {
      return res.redirect(
        `/browse?subject=${encodeURIComponent(
          redirectSubject
        )}&professor=${encodeURIComponent(redirectProfessor)}`
      );
    }

    // Fallback
    return res.redirect("/browse");
  } catch (err) {
    console.error("rate error:", err);
    return res.status(500).send("Rating failed.");
  }
});

// debug route: see current session user
app.get("/api/me", (req, res) => {
  res.json({ user: getCurrentUser(req) });
});

// ----- upload API -----
app.post(
  "/api/upload",
  requireAuth,
  requireIeEmail,
  upload.single("file"),
  async (req, res) => {
    try {
      const { subject, professor, title } = req.body;
      const file = req.file;

      // --- basic validation ---
      if (!allowedSubjects.includes(subject)) {
        return res.status(400).send("Invalid subject");
      }
      if (!allowedProfessors.includes(professor)) {
        return res.status(400).send("Invalid professor");
      }
      if (!file) {
        return res.status(400).send("File is required");
      }

      // --- build a safe title and blob name ---
      const safeTitle = String(title || "")
        .trim()
        .substring(0, 100)
        .replace(/[^a-z0-9_\- ]/gi, "_");

      const blobName = `${subject}/${professor}/${Date.now()}_${
        safeTitle || "notes"
      }`;

      // --- upload to Azure Blob Storage (or simulate locally) ---
      const blobClient = getBlobServiceClient();

      if (blobClient) {
        // Real Azure upload
        const containerClient = blobClient.getContainerClient(notesContainerName);
        const blockBlobClient = containerClient.getBlockBlobClient(blobName);

        await blockBlobClient.uploadData(file.buffer, {
          blobHTTPHeaders: { blobContentType: file.mimetype }
        });
      } else {
        // Local dev: only log what would happen
        console.log("DEV MODE — would upload to blob:", {
          container: notesContainerName,
          blobName,
          size: file.size
        });
        // IMPORTANT: no 'return' here, we still go on to SQL + redirect
      }

      // --- save metadata into SQL 'notes' table with user_id (if SQL is configured) ---
      try {
        const pool = await getSqlPool();
        if (pool) {
          const email = req.user.email;
          const userId = await getOrCreateUserId(email);

          await pool
            .request()
            .input("subject", sql.NVarChar(50), subject)
            .input("professor", sql.NVarChar(100), professor)
            .input("title", sql.NVarChar(200), title || safeTitle || "notes")
            .input("blob_path", sql.NVarChar(400), blobName)
            .input("uploader_email", sql.NVarChar(200), email)
            .input("user_id", sql.Int, userId)
            .query(
              `INSERT INTO notes (subject, professor, title, blob_path, uploader_email, user_id)
               VALUES (@subject, @professor, @title, @blob_path, @uploader_email, @user_id);`
            );
        } else {
          console.log(
            "No SQL_CONNECTION_STRING set; skipping SQL insert for notes."
          );
        }
      } catch (dbErr) {
        console.error("Failed to insert note into SQL:", dbErr);
        // important: we do NOT fail the request here,
        // because the file is already uploaded to Blob
      }

      // --- final response to user ---
      return res.redirect(
        `/browse?subject=${encodeURIComponent(
          subject
        )}&professor=${encodeURIComponent(professor)}`
      );
    } catch (err) {
      console.error("upload error:", err);
      return res.status(500).send("Upload failed: " + String(err));
    }
  }
);

// ----- start server -----
const port = process.env.PORT || 8080;
app.listen(port, () => {
  console.log(`server listening on ${port}`);
});
