
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json; charset=utf-8"
};

const ADMIN_SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const STUDENT_SESSION_MS = 30 * 24 * 60 * 60 * 1000;

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: CORS
  });
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

async function hashText(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(salt),
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function normalizePhone(value) {
  return String(value || "")
    .trim()
    .replace(/[\s\-().]/g, "");
}

function normalizeClass(value) {
  const input = String(value || "")
    .trim()
    .toUpperCase();

  if (input.includes("OTKP")) return "OTKP";
  if (input.includes("TKR")) return "TKR";

  return "";
}

async function prepareDB(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS app_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      state_json TEXT NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await db.prepare(`
    INSERT OR IGNORE INTO app_state (id, state_json, version)
    VALUES (1, '{}', 1)
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      actor TEXT,
      details TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS admin_sessions (
      token TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS student_accounts (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      class_name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS student_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )
  `).run();

}

function normalizeState(original) {
  const state = structuredClone(original || {});
  state.data = Array.isArray(state.data) ? state.data : (Array.isArray(state.kas_data) ? state.kas_data : []);
  state.members = Array.isArray(state.members) ? state.members : (Array.isArray(state.kas_members) ? state.kas_members : []);
  state.users = Array.isArray(state.users) ? state.users : (Array.isArray(state.kas_users) ? state.kas_users : []);
  state.admins = Array.isArray(state.admins) ? state.admins : (Array.isArray(state.kas_admins) ? state.kas_admins : []);
  state.pikets = Array.isArray(state.pikets) ? state.pikets : (Array.isArray(state.kas_piket) ? state.kas_piket : []);
  state.holidays = Array.isArray(state.holidays) ? state.holidays : (Array.isArray(state.kas_holidays) ? state.kas_holidays : []);
  state.setting = state.setting && typeof state.setting === "object"
    ? state.setting
    : (state.kas_setting && typeof state.kas_setting === "object" ? state.kas_setting : {});
  delete state.kas_data;
  delete state.kas_members;
  delete state.kas_users;
  delete state.kas_admins;
  delete state.kas_piket;
  delete state.kas_holidays;
  delete state.kas_setting;
  return state;
}

async function getState(db) {
  const row = await db.prepare(
    "SELECT state_json, version FROM app_state WHERE id = 1"
  ).first();

  try {
    return {
      state: normalizeState(JSON.parse(row?.state_json || "{}")),
      version: row?.version || 1
    };
  } catch {
    return { state: {}, version: 1 };
  }
}

async function saveState(db, state) {
  state = normalizeState(state);
  await db.prepare(`
    UPDATE app_state
    SET state_json = ?,
        version = version + 1,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = 1
  `).bind(JSON.stringify(state)).run();

  return getState(db);
}

async function logActivity(db, action, actor, details = "") {
  await db.prepare(`
    INSERT INTO activity_logs (action, actor, details)
    VALUES (?, ?, ?)
  `).bind(action, actor || "Sistem", details).run();
}

function getBearer(request) {
  const header = request.headers.get("Authorization") || "";
  return header.startsWith("Bearer ")
    ? header.slice(7).trim()
    : "";
}

async function requireAdmin(request, db) {
  const token = getBearer(request);
  if (!token) return null;

  const row = await db.prepare(`
    SELECT token FROM admin_sessions
    WHERE token = ? AND expires_at > ?
  `).bind(token, Date.now()).first();

  return row ? { token, role: "admin" } : null;
}

async function requireStudent(request, db) {
  const token = getBearer(request);
  if (!token) return null;

  const tokenHash = await hashText(token);

  const row = await db.prepare(`
    SELECT s.user_id, a.name, a.class_name, a.phone
    FROM student_sessions s
    JOIN student_accounts a ON a.id = s.user_id
    WHERE s.token_hash = ?
      AND s.expires_at > ?
      AND a.active = 1
  `).bind(tokenHash, Date.now()).first();

  if (!row) return null;

  return {
    id: row.user_id,
    name: row.name,
    nama: row.name,
    kelas: row.class_name,
    phone: row.phone,
    wa: row.phone,
    role: "student"
  };
}

function cleanStudentState(original, student) {
  const state = normalizeState(original);

  state.members = state.members.map(member => {
    const copy = { ...member };
    const isSelf =
      String(copy.id) === String(student.id) ||
      String(copy.wa || copy.phone || "") === String(student.phone);
    if (!isSelf) {
      delete copy.wa;
      delete copy.phone;
      delete copy.telepon;
    }
    return copy;
  });

  state.users = state.users
    .filter(user =>
      String(user.memberId || user.id) === String(student.id) ||
      String(user.wa || user.phone || "") === String(student.phone)
    )
    .map(user => {
      const copy = { ...user };
      delete copy.pass;
      delete copy.password;
      delete copy.password_hash;
      delete copy.password_salt;
      return copy;
    });

  state.admins = [];
  delete state.setting.pin;
  delete state.setting.password;
  return state;
}

async function handle(request, env) {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: CORS
    });
  }

  if (!env.DB) {
    return response({
      success: false,
      error: "Binding D1 DB belum dipasang."
    }, 500);
  }

  await prepareDB(env.DB);

  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // HEALTH CHECK
  if (path === "/api/health" && method === "GET") {
    return response({
      success: true,
      status: "online",
      store: "UANG KAS - SMK BINA ILMU",
      message: "Worker dan database siap"
    });
  }

  // LOGIN ADMIN
  if (path === "/api/admin/login" && method === "POST") {
    if (!env.ADMIN_KEY) {
      return response({
        error: "ADMIN_KEY belum dipasang di Worker Secrets."
      }, 500);
    }

    const body = await request.json().catch(() => ({}));

    const password = String(
      body.password ||
      body.key ||
      body.adminKey ||
      ""
    );

    if (!password || password !== env.ADMIN_KEY) {
      return response({
        error: "Kunci admin salah."
      }, 401);
    }

    const token = randomToken();
    const expires = Date.now() + ADMIN_SESSION_MS;

    await env.DB.prepare(`
      INSERT INTO admin_sessions (token, expires_at)
      VALUES (?, ?)
    `).bind(token, expires).run();

    await logActivity(
      env.DB,
      "LOGIN ADMIN",
      "Admin",
      "Admin masuk ke sistem"
    );

    return response({
      success: true,
      token,
      role: "admin",
      expires_at: expires
    });
  }

  // REGISTRASI SISWA
  if (path === "/api/student/register" && method === "POST") {
    const body = await request.json().catch(() => ({}));

    const name = String(
      body.name || body.nama || body.studentName || ""
    ).trim();

    const kelas = normalizeClass(
      body.class ||
      body.kelas ||
      body.class_name ||
      body.kelasMurid
    );

    const phone = normalizePhone(
      body.phone ||
      body.wa ||
      body.telepon ||
      body.nomorHP
    );

    const password = String(
      body.password ||
      body.pass ||
      ""
    );

    if (name.length < 2 || name.length > 60) {
      return response({
        error: "Nama harus 2 sampai 60 karakter."
      }, 400);
    }

    if (!kelas) {
      return response({
        error: "Kelas tidak valid. Pilih OTKP atau TKR.",
        received_class: String(body.class || body.kelas || "")
      }, 400);
    }

    if (!/^[0-9+]{8,16}$/.test(phone)) {
      return response({
        error: "Nomor HP tidak valid. Gunakan 8 sampai 16 angka."
      }, 400);
    }

    if (password.length < 6 || password.length > 100) {
      return response({
        error: "Password harus 6 sampai 100 karakter."
      }, 400);
    }

    const exists = await env.DB.prepare(`
      SELECT id FROM student_accounts WHERE phone = ?
    `).bind(phone).first();

    if (exists) {
      return response({
        error: "Nomor HP sudah terdaftar. Silakan login."
      }, 409);
    }

    const id = crypto.randomUUID();
    const salt = randomToken().slice(0, 32);
    const passwordHash = await hashPassword(password, salt);
    const createdAt = new Date().toISOString();

    const token = randomToken();
    const tokenHash = await hashText(token);
    const expires = Date.now() + STUDENT_SESSION_MS;

    // Siapkan data aplikasi.
    const current = await getState(env.DB);
    const state = normalizeState(current.state || {});

    state.members.push({
      id,
      name,
      nama: name,
      kelas,
      wa: phone,
      createdAt,
      weeklyBills: {}
    });

    state.users.push({
      id,
      memberId: id,
      name,
      nama: name,
      kelas,
      phone,
      wa: phone,
      createdAt
    });

    // Simpan akun, data global, sesi, dan log secara berurutan
    // dalam satu batch D1.
    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO student_accounts
            (id, name, class_name, phone, password_hash,
             password_salt, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).bind(
          id,
          name,
          kelas,
          phone,
          passwordHash,
          salt,
          createdAt
        ),

        env.DB.prepare(`
          UPDATE app_state
          SET state_json = ?,
              version = version + 1,
              updated_at = CURRENT_TIMESTAMP
          WHERE id = 1
        `).bind(JSON.stringify(state)),

        env.DB.prepare(`
          INSERT INTO student_sessions
            (token_hash, user_id, expires_at)
          VALUES (?, ?, ?)
        `).bind(tokenHash, id, expires),

        env.DB.prepare(`
          INSERT INTO activity_logs (action, actor, details)
          VALUES (?, ?, ?)
        `).bind(
          "REGISTRASI SISWA",
          name,
          kelas + " - " + phone
        )
      ]);
    } catch (error) {
      const duplicate = await env.DB.prepare(`
        SELECT id FROM student_accounts WHERE phone = ?
      `).bind(phone).first().catch(() => null);

      if (duplicate) {
        return response({
          error: "Nomor HP sudah terdaftar. Silakan login."
        }, 409);
      }

      return response({
        error: "Gagal menyimpan pendaftaran.",
        detail: error.message
      }, 500);
    }

    return response({
      success: true,
      message: "Pendaftaran berhasil.",
      token,
      role: "student",
      user: {
        id,
        name,
        nama: name,
        kelas,
        phone,
        wa: phone
      },
      expires_at: expires
    }, 201);
  }

  // LOGIN SISWA
  if (path === "/api/student/login" && method === "POST") {
    const body = await request.json().catch(() => ({}));

    const phone = normalizePhone(
      body.phone ||
      body.wa ||
      body.telepon ||
      body.nomorHP
    );

    const password = String(
      body.password ||
      body.pass ||
      ""
    );

    if (!phone || !password) {
      return response({
        error: "Nomor HP dan password wajib diisi."
      }, 400);
    }

    const account = await env.DB.prepare(`
      SELECT *
      FROM student_accounts
      WHERE phone = ? AND active = 1
    `).bind(phone).first();

    if (!account) {
      return response({
        error: "Nomor HP atau password salah."
      }, 401);
    }

    const check = await hashPassword(
      password,
      account.password_salt
    );

    if (check !== account.password_hash) {
      return response({
        error: "Nomor HP atau password salah."
      }, 401);
    }

    const token = randomToken();
    const tokenHash = await hashText(token);
    const expires = Date.now() + STUDENT_SESSION_MS;

    await env.DB.prepare(`
      INSERT INTO student_sessions
        (token_hash, user_id, expires_at)
      VALUES (?, ?, ?)
    `).bind(tokenHash, account.id, expires).run();

    await logActivity(
      env.DB,
      "LOGIN SISWA",
      account.name,
      account.class_name
    );

    return response({
      success: true,
      message: "Login berhasil.",
      token,
      role: "student",
      user: {
        id: account.id,
        name: account.name,
        nama: account.name,
        kelas: account.class_name,
        phone: account.phone,
        wa: account.phone
      },
      expires_at: expires
    });
  }

  // LOGOUT ADMIN
  if (path === "/api/admin/logout" && method === "POST") {
    const token = getBearer(request);

    if (token) {
      await env.DB.prepare(`
        DELETE FROM admin_sessions WHERE token = ?
      `).bind(token).run();
    }

    return response({ success: true });
  }

  // LOGOUT SISWA
  if (path === "/api/student/logout" && method === "POST") {
    const token = getBearer(request);

    if (token) {
      await env.DB.prepare(`
        DELETE FROM student_sessions WHERE token_hash = ?
      `).bind(await hashText(token)).run();
    }

    return response({ success: true });
  }

  // DATA GLOBAL UNTUK SISWA
  if (path === "/api/student/state" && method === "GET") {
    const student = await requireStudent(request, env.DB);

    if (!student) {
      return response({
        error: "Sesi siswa tidak valid. Silakan login kembali."
      }, 401);
    }

    const result = await getState(env.DB);

    return response({
      success: true,
      state: cleanStudentState(result.state, student),
      version: result.version,
      user: student
    });
  }

  // DATA GLOBAL ADMIN
  if (path === "/api/state" && method === "GET") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({
        error: "Akses ditolak. Silakan login admin."
      }, 401);
    }

    const result = await getState(env.DB);

    return response({
      success: true,
      state: result.state,
      version: result.version
    });
  }

  // SIMPAN DATA GLOBAL ADMIN
  if (path === "/api/state" && method === "PUT") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({
        error: "Akses ditolak. Silakan login admin."
      }, 401);
    }

    const body = await request.json().catch(() => ({}));

    if (
      !body.state ||
      typeof body.state !== "object" ||
      Array.isArray(body.state)
    ) {
      return response({
        error: "Format state tidak valid."
      }, 400);
    }

    const result = await saveState(env.DB, body.state);

    await logActivity(
      env.DB,
      "SIMPAN DATA GLOBAL",
      "Admin",
      "Data aplikasi diperbarui"
    );

    return response({
      success: true,
      version: result.version,
      updated_at: new Date().toISOString()
    });
  }

  // BACKUP GLOBAL
  if (path === "/api/admin/backup" && method === "GET") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const result = await getState(env.DB);

    await logActivity(
      env.DB,
      "BACKUP GLOBAL",
      "Admin"
    );

    return response({
      success: true,
      state: result.state,
      version: result.version,
      created_at: new Date().toISOString()
    });
  }

  // RESTORE GLOBAL
  if (path === "/api/admin/restore" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const body = await request.json().catch(() => ({}));

    if (
      !body.state ||
      typeof body.state !== "object" ||
      Array.isArray(body.state)
    ) {
      return response({
        error: "Data backup tidak valid."
      }, 400);
    }

    await saveState(env.DB, body.state);

    await logActivity(
      env.DB,
      "RESTORE GLOBAL",
      "Admin",
      "Backup dipulihkan"
    );

    return response({
      success: true,
      message: "Backup berhasil dipulihkan."
    });
  }

  // RESET GLOBAL
  if (path === "/api/admin/reset-global" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const body = await request.json().catch(() => ({}));

    if (body.confirmation !== "RESET GLOBAL UANG KAS") {
      return response({
        error: "Konfirmasi reset tidak cocok."
      }, 400);
    }

    const { state: oldState } = await getState(env.DB);
    const oldSetting = oldState.setting || {};

    const newSetting = {
      ...oldSetting,
      target: 0
    };

    delete newSetting.pin;
    delete newSetting.password;

    const freshState = {
      data: [],
      members: [],
      users: [],
      admins: [],
      pikets: [],
      holidays: [],
      setting: newSetting
    };

    await saveState(env.DB, freshState);

    await env.DB.batch([
      env.DB.prepare("DELETE FROM student_sessions"),
      env.DB.prepare("DELETE FROM student_accounts")
    ]);

    await logActivity(
      env.DB,
      "RESET GLOBAL",
      "Admin",
      "Data siswa, transaksi, tagihan, jadwal, dan libur kas direset"
    );

    return response({
      success: true,
      message: "Reset Global berhasil. Pengaturan sekolah dipertahankan dan target direset."
    });
  }

  // RESET TARGET
  if (path === "/api/admin/reset-target" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const { state } = await getState(env.DB);

    state.setting = state.setting || {};
    state.setting.target = 0;

    await saveState(env.DB, state);

    await logActivity(
      env.DB,
      "RESET TARGET",
      "Admin",
      "Target kas direset tanpa menghapus transaksi"
    );

    return response({
      success: true,
      message: "Target berhasil direset. Transaksi tidak berubah."
    });
  }

  // LOG AKTIVITAS
  if (path === "/api/admin/logs" && method === "GET") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const result = await env.DB.prepare(`
      SELECT id, action, actor, details, created_at
      FROM activity_logs
      ORDER BY id DESC
      LIMIT 200
    `).all();

    return response({
      success: true,
      logs: result.results || []
    });
  }

  // HAPUS SEMUA RIWAYAT LOGIN SISWA DAN ADMIN, TANPA MENGHAPUS AKUN/SESI
  if (path === "/api/admin/login-history/clear-all" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);
    if (!admin) return response({ error: "Akses ditolak." }, 401);
    const body = await request.json().catch(() => ({}));
    if (body.confirmation !== "HAPUS SEMUA RIWAYAT LOGIN") {
      return response({ error: "Konfirmasi penghapusan tidak cocok." }, 400);
    }
    const before = await env.DB.prepare(`
      SELECT COUNT(*) AS total FROM activity_logs
      WHERE UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).first();
    await env.DB.prepare(`
      DELETE FROM activity_logs
      WHERE UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).run();
    const remaining = await env.DB.prepare(`
      SELECT COUNT(*) AS total FROM activity_logs
      WHERE UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).first();
    if (Number(remaining?.total || 0) !== 0) {
      return response({ success:false, error:"Sebagian riwayat login belum terhapus." }, 500);
    }
    const deleted = Number(before?.total || 0);
    return response({ success:true, deleted, message: deleted + " riwayat login siswa/admin berhasil dihapus permanen. Akun tetap aman." });
  }

  // HAPUS HANYA RIWAYAT TRANSAKSI. Tagihan, akun, anggota, sesi, dan pengaturan dipertahankan.
  if (path === "/api/admin/clear-transaction-history" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);
    if (!admin) return response({ error: "Akses ditolak." }, 401);
    const body = await request.json().catch(() => ({}));
    if (body.confirmation !== "HAPUS RIWAYAT TRANSAKSI") {
      return response({ error: "Konfirmasi penghapusan tidak cocok." }, 400);
    }

    const current = await getState(env.DB);
    const state = normalizeState(current.state || {});
    const deleted = Array.isArray(state.data) ? state.data.length : 0;
    state.data = [];

    await saveState(env.DB, state);
    const verified = await getState(env.DB);
    const remaining = Array.isArray(verified.state?.data) ? verified.state.data.length : 0;
    if (remaining !== 0) {
      return response({ success: false, error: "Verifikasi gagal: riwayat transaksi masih tersimpan." }, 500);
    }

    await logActivity(
      env.DB,
      "HAPUS RIWAYAT TRANSAKSI",
      "Admin",
      deleted + " transaksi dihapus; akun, anggota, sesi, pengaturan, dan tagihan mingguan dipertahankan."
    );

    return response({
      success: true,
      deleted_transactions: deleted,
      remaining_transactions: remaining,
      message: deleted + " riwayat transaksi berhasil dihapus permanen. Akun, anggota, sesi login, pengaturan, dan tagihan mingguan tetap aman."
    });
  }

  // HAPUS TRANSAKSI DAN TAGIHAN KAS, PERTAHANKAN IDENTITAS/AKUN
  if (path === "/api/admin/clear-kas-data" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);
    if (!admin) return response({ error: "Akses ditolak." }, 401);
    const body = await request.json().catch(() => ({}));
    if (body.confirmation !== "HAPUS DATA KAS") {
      return response({ error: "Konfirmasi penghapusan tidak cocok." }, 400);
    }
    const current = await getState(env.DB);
    const state = normalizeState(current.state || {});
    const transactionCount = Array.isArray(state.data) ? state.data.length : 0;
    state.data = [];
    state.members = (Array.isArray(state.members) ? state.members : []).map(member => ({
      ...member,
      createdAt: new Date().toISOString().slice(0,10),
      weeklyBills: {}
    }));
    await saveState(env.DB, state);
    await logActivity(env.DB, "HAPUS DATA KAS", "Admin", transactionCount + " transaksi dan tagihan mingguan dikosongkan; akun dipertahankan");
    return response({ success:true, deleted_transactions:transactionCount, message:"Data transaksi dan tagihan kas berhasil dikosongkan. Akun admin, akun siswa, daftar anggota, dan riwayat login tetap dipertahankan." });
  }

  // HAPUS RIWAYAT LOGIN TERPILIH SAJA
  if (path === "/api/admin/login-history" && method === "POST") {
    const admin = await requireAdmin(request, env.DB);

    if (!admin) {
      return response({ error: "Akses ditolak." }, 401);
    }

    const body = await request.json().catch(() => ({}));
    const ids = [...new Set((Array.isArray(body.ids) ? body.ids : [])
      .map(id => Number(id))
      .filter(id => Number.isSafeInteger(id) && id > 0))];

    if (!ids.length) {
      return response({ error: "Pilih minimal satu riwayat login." }, 400);
    }

    const placeholders = ids.map(() => "?").join(",");
    const eligible = await env.DB.prepare(`
      SELECT id
      FROM activity_logs
      WHERE id IN (${placeholders})
        AND UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).bind(...ids).all();

    const eligibleIds = (eligible.results || []).map(row => Number(row.id));
    if (eligibleIds.length) {
      const deletePlaceholders = eligibleIds.map(() => "?").join(",");
      await env.DB.prepare(`
        DELETE FROM activity_logs
        WHERE id IN (${deletePlaceholders})
          AND UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
      `).bind(...eligibleIds).run();
    }

    const remaining = eligibleIds.length
      ? await env.DB.prepare(`
          SELECT COUNT(*) AS total
          FROM activity_logs
          WHERE id IN (${eligibleIds.map(() => "?").join(",")})
            AND UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
        `).bind(...eligibleIds).first()
      : { total: 0 };

    const deleted = Math.max(0, eligibleIds.length - Number(remaining?.total || 0));
    if (Number(remaining?.total || 0) > 0) {
      return response({
        success: false,
        deleted,
        error: "Sebagian riwayat login belum berhasil dihapus. Muat ulang lalu coba lagi."
      }, 500);
    }

    // Jangan membuat log baru di sini agar penghapusan tidak meninggalkan
    // catatan yang terlihat seperti riwayat login masih tersisa.
    return response({
      success: true,
      deleted,
      message: deleted + " riwayat login berhasil dihapus permanen."
    });
  }

  return response({
    success: false,
    error: "Endpoint tidak ditemukan.",
    path,
    method
  }, 404);
}

export default {
  async scheduled(controller, env, ctx) {
    if (!env.DB) throw new Error("Binding D1 DB belum dipasang.");
    await prepareDB(env.DB);

    // Minggu 23.59 WIB: hapus HANYA log login admin dan siswa.
    // Akun, sesi, registrasi, transaksi, dan data kas tidak disentuh.
    await env.DB.prepare(`
      DELETE FROM activity_logs
      WHERE UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).run();

    // Verifikasi langsung dari D1. Jika masih ada, tandai eksekusi gagal.
    const remaining = await env.DB.prepare(`
      SELECT COUNT(*) AS total
      FROM activity_logs
      WHERE UPPER(TRIM(action)) IN ('LOGIN ADMIN', 'LOGIN SISWA')
    `).first();

    if (Number(remaining?.total || 0) !== 0) {
      throw new Error("Verifikasi gagal: masih ada " + Number(remaining?.total || 0) + " riwayat login tersisa.");
    }
  },

  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      return response({
        success: false,
        error: "Terjadi kesalahan pada server.",
        detail: error?.message || String(error)
      }, 500);
    }
  }
};
