const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
require('dotenv').config();
const { Resend } = require('resend');
const cloudinary = require('cloudinary').v2;
const multer = require('multer');
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, HeadObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const { Worker } = require('worker_threads');

const app = express();
app.use(cors());
app.use(express.json({ limit: '50mb' }));

const ownershipEnabled = process.env.BIMCHAT_PRODUCT_OWNERSHIP === '1';
const rawPool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

const pool = require('./product-writer-fences.cjs')({enabled:ownershipEnabled,app,rawPool});
require('./revit-panel.cjs')(app,rawPool,authenticateToken);
if (process.env.BIMCHAT_TEAM_ACCESS==='1') require('./team-access/routes.cjs').mount({app,pool:rawPool,auth:authenticateToken,writePool:ownershipEnabled?pool:null,store:{
 put:async(Key,Body)=>{await b2Client.send(new PutObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key,Body,ContentType:'application/octet-stream'}))},
 read:async Key=>(await b2Client.send(new GetObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key}))).Body.transformToByteArray(),
 get:(Key,name)=>getSignedUrl(b2Client,new GetObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key,ResponseContentDisposition:"attachment; filename*=UTF-8''"+encodeURIComponent(name).replace(/['()*]/g,x=>'%'+x.charCodeAt(0).toString(16))}),{expiresIn:120})
}});
const catalogNotifications = require('./product-catalog-notifications.cjs')({pool:rawPool});
require('./archive-folders/routes.cjs')({app,pool:rawPool,auth:authenticateToken,store:{
 put:(Key,Body)=>b2Client.send(new PutObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key,Body,ContentType:'application/octet-stream'})),
 read:async Key=>(await b2Client.send(new GetObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key}))).Body.transformToByteArray()
},enabled:process.env.BIMCHAT_ARCHIVE_FOLDERS==='1',ownershipEnabled});
app.use(catalogNotifications.middleware);
catalogNotifications.mount(app,authenticateToken);

// ==================== CLOUDINARY CONFIG ====================

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
});

if (!process.env.CLOUDINARY_CLOUD_NAME) {
    console.error('⚠️  CLOUDINARY credentials not configured!');
} else {
    console.log('✅ Cloudinary configured:', process.env.CLOUDINARY_CLOUD_NAME);
}

// ==================== BACKBLAZE B2 CONFIG ====================

let b2Client = null;
if (process.env.B2_KEY_ID && process.env.B2_APPLICATION_KEY && process.env.B2_ENDPOINT) {
    b2Client = new S3Client({
        endpoint: 'https://' + process.env.B2_ENDPOINT,
        region: 'auto',
        ...(ownershipEnabled ? {maxAttempts:1} : {}),
        credentials: {
            accessKeyId: process.env.B2_KEY_ID,
            secretAccessKey: process.env.B2_APPLICATION_KEY
        }
    });
    console.log('✅ Backblaze B2 configured:', process.env.B2_BUCKET_NAME);
} else {
    console.warn('⚠️  Backblaze B2 not configured - cloud file storage disabled');
}

const ALLOWED_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.gif', '.pdf', '.dwg', '.rvt'];

const storage = new CloudinaryStorage({
    cloudinary: cloudinary,
    params: (req, file) => {
        const ext = file.originalname.toLowerCase().substring(file.originalname.lastIndexOf('.'));
        const isImage = ['.jpg', '.jpeg', '.png', '.gif'].includes(ext);
        
        return {
            folder: 'bimchat',
            resource_type: isImage ? 'image' : 'raw',
            public_id: `${Date.now()}_${file.originalname.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9]/g, '_')}`,
            format: isImage ? undefined : ext.substring(1)
        };
    }
});

const fileFilter = (req, file, cb) => {
    const ext = file.originalname.toLowerCase().substring(file.originalname.lastIndexOf('.'));
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
        return cb(new Error(`File type not allowed. Allowed: ${ALLOWED_EXTENSIONS.join(', ')}`), false);
    }
    cb(null, true);
};

const upload = multer({
    storage: storage,
    fileFilter: fileFilter,
    limits: {
        fileSize: 10 * 1024 * 1024 // 10 MB
    }
});

const ownershipUploads = ownershipEnabled && b2Client ? require('./product-upload-receipts.cjs')({
    rawPool,
    r2: require('./product-r2-streaming.cjs')({client:b2Client,bucket:process.env.B2_BUCKET_NAME,HeadObjectCommand,GetObjectCommand,PutObjectCommand}),
    signUpload: key => getSignedUrl(b2Client,new PutObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key:key,ContentType:'application/octet-stream'}),{expiresIn:3600})
}) : null;

if (ownershipUploads) require('./product-sync-batches.cjs')({rawPool,uploads:ownershipUploads}).mount(app,authenticateToken);

// Email transporter for password reset
const resend = new Resend(process.env.RESEND_API_KEY);
if (process.env.RESEND_API_KEY) {
    console.log('✅ Resend email service configured');
} else {
    console.warn('⚠️  RESEND_API_KEY not configured - password reset emails disabled');
}

async function initDB() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'BIM Specialist',
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`ALTER TABLE revit_files ADD CONSTRAINT revit_files_guid_unique UNIQUE (revit_project_guid)`); } catch {}

        try { await pool.query(`ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'BIM Specialist'`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS password_resets (
                id SERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                token TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                used BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS projects (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                created_by INTEGER REFERENCES users(id),
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`ALTER TABLE projects ADD COLUMN description TEXT`); } catch {}
        try { await pool.query(`ALTER TABLE projects ADD COLUMN status TEXT DEFAULT 'Active'`); } catch {}
        try { await pool.query(`ALTER TABLE projects ADD COLUMN deadline TIMESTAMP`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS project_members (
                id SERIAL PRIMARY KEY,
                project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
                user_email TEXT NOT NULL,
                role TEXT DEFAULT 'Specialist',
                added_at TIMESTAMP DEFAULT NOW(),
                UNIQUE(project_id, user_email)
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_members_project ON project_members(project_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_members_email ON project_members(user_email)`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS revit_files (
                id SERIAL PRIMARY KEY,
                project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
                file_name TEXT NOT NULL,
                file_path TEXT,
                revit_project_guid TEXT,
                linked_by TEXT,
                linked_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_revit_files_project ON revit_files(project_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_revit_files_guid ON revit_files(revit_project_guid)`); } catch {}

        // ==================== PROJECT FOLDERS (nendarjet, max 2 nivele) ====================
        await pool.query(`
            CREATE TABLE IF NOT EXISTS project_folders (
                id SERIAL PRIMARY KEY,
                project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
                parent_id INTEGER REFERENCES project_folders(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                created_by TEXT,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_folders_project ON project_folders(project_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_folders_parent ON project_folders(parent_id)`); } catch {}

        // Lidhja e nje revit_file me nje folder (nendarje)
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN folder_id INTEGER REFERENCES project_folders(id) ON DELETE SET NULL`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_revit_files_folder ON revit_files(folder_id)`); } catch {}

        // ==================== CHAT CONVERSATIONS (DM + Grupe, me nivele) ====================
        await pool.query(`
            CREATE TABLE IF NOT EXISTS conversations (
                id SERIAL PRIMARY KEY,
                project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
                type TEXT NOT NULL DEFAULT 'group',
                name TEXT,
                level TEXT NOT NULL DEFAULT 'project',
                folder_id INTEGER REFERENCES project_folders(id) ON DELETE CASCADE,
                file_id INTEGER REFERENCES revit_files(id) ON DELETE CASCADE,
                created_by TEXT,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_conversations_project ON conversations(project_id)`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS conversation_members (
                conversation_id INTEGER REFERENCES conversations(id) ON DELETE CASCADE,
                user_email TEXT NOT NULL,
                added_at TIMESTAMP DEFAULT NOW(),
                PRIMARY KEY (conversation_id, user_email)
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_conv_members_email ON conversation_members(user_email)`); } catch {}

        // Mesazhet tani mund t'i perkasin nje 'conversation' (chat-i i ri).
        try { await pool.query(`ALTER TABLE messages ADD COLUMN conversation_id INTEGER REFERENCES conversations(id) ON DELETE CASCADE`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id)`); } catch {}

        // Per "Convert message -> Task": ruajme nga cili mesazh u krijua task-u.
        try { await pool.query(`ALTER TABLE tasks ADD COLUMN source_message_id TEXT`); } catch {}

        // Web viewer: tabela lidhese ElementId <-> IfcGuid per cdo file
        await pool.query(`
            CREATE TABLE IF NOT EXISTS element_mapping (
                id SERIAL PRIMARY KEY,
                file_id INTEGER REFERENCES revit_files(id) ON DELETE CASCADE,
                element_id BIGINT,
                ifc_guid TEXT,
                element_name TEXT
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_elmap_file_guid ON element_mapping(file_id, ifc_guid)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_elmap_file_elid ON element_mapping(file_id, element_id)`); } catch {}

        // Web viewer: kolona te revit_files per IFC + Fragments
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN ifc_r2_key TEXT`); } catch {}
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN ifc_uploaded_at TIMESTAMP`); } catch {}
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN frag_r2_key TEXT`); } catch {}
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN frag_status TEXT`); } catch {}
        try { await pool.query(`ALTER TABLE revit_files ADD COLUMN frag_error TEXT`); } catch {}

        // ==================== BIMCHAT DRIVE TABLES ====================
        
        // Cloud files - actual .rvt files stored in B2
        await pool.query(`
            CREATE TABLE IF NOT EXISTS cloud_files (
                id SERIAL PRIMARY KEY,
                project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
                file_name TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                b2_key TEXT NOT NULL UNIQUE,
                file_size BIGINT,
                current_version INTEGER DEFAULT 1,
                uploaded_by TEXT,
                uploaded_at TIMESTAMP DEFAULT NOW(),
                last_modified TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_cloud_files_project ON cloud_files(project_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_cloud_files_path ON cloud_files(relative_path)`); } catch {}

        // File versions - history of each version
        await pool.query(`
            CREATE TABLE IF NOT EXISTS file_versions (
                id SERIAL PRIMARY KEY,
                cloud_file_id INTEGER REFERENCES cloud_files(id) ON DELETE CASCADE,
                version INTEGER NOT NULL,
                b2_key TEXT NOT NULL,
                file_size BIGINT,
                uploaded_by TEXT,
                uploaded_at TIMESTAMP DEFAULT NOW(),
                comment TEXT
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_file_versions_file ON file_versions(cloud_file_id)`); } catch {}

        // File locks - who has the file open
        await pool.query(`
            CREATE TABLE IF NOT EXISTS file_locks (
                id SERIAL PRIMARY KEY,
                cloud_file_id INTEGER REFERENCES cloud_files(id) ON DELETE CASCADE UNIQUE,
                locked_by TEXT NOT NULL,
                locked_by_name TEXT,
                machine_name TEXT,
                locked_at TIMESTAMP DEFAULT NOW(),
                expires_at TIMESTAMP,
                heartbeat_at TIMESTAMP DEFAULT NOW()
            )
        `);
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_file_locks_user ON file_locks(locked_by)`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                project_name TEXT NOT NULL,
                description TEXT NOT NULL,
                assignee TEXT,
                created_by TEXT,
                element_id INTEGER DEFAULT -1,
                element_name TEXT,
                view_name TEXT,
                status TEXT DEFAULT 'Open',
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS comments (
                id TEXT PRIMARY KEY,
                task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
                author TEXT,
                text TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS notifications (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                message TEXT NOT NULL,
                created_by TEXT,
                task_id TEXT,
                project_name TEXT,
                is_read BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                project_name TEXT NOT NULL,
                sender TEXT NOT NULL,
                receiver TEXT,
                message TEXT NOT NULL,
                element_id INTEGER DEFAULT -1,
                element_name TEXT,
                is_read BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        try { await pool.query(`ALTER TABLE messages ADD COLUMN element_id INTEGER DEFAULT -1`); } catch {}
        try { await pool.query(`ALTER TABLE messages ADD COLUMN element_name TEXT`); } catch {}
        await pool.query(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS priority TEXT NOT NULL DEFAULT 'Normal', ADD COLUMN IF NOT EXISTS due_date DATE`);
        try { await pool.query(`ALTER TABLE tasks ADD COLUMN file_id INTEGER REFERENCES revit_files(id) ON DELETE SET NULL`); } catch {}
        try { await pool.query(`ALTER TABLE messages ADD COLUMN file_id INTEGER REFERENCES revit_files(id) ON DELETE SET NULL`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_tasks_file ON tasks(file_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_messages_file ON messages(file_id)`); } catch {}

        await pool.query(`
            CREATE TABLE IF NOT EXISTS attachments (
                id TEXT PRIMARY KEY,
                user_email TEXT NOT NULL,
                file_url TEXT NOT NULL,
                file_name TEXT NOT NULL,
                file_type TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                cloudinary_public_id TEXT NOT NULL,
                resource_type TEXT DEFAULT 'image',
                message_id TEXT REFERENCES messages(id) ON DELETE CASCADE,
                task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
                comment_id TEXT REFERENCES comments(id) ON DELETE CASCADE,
                created_at TIMESTAMP DEFAULT NOW()
            )
        `);

        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_attachments_task ON attachments(task_id)`); } catch {}
        try { await pool.query(`CREATE INDEX IF NOT EXISTS idx_attachments_comment ON attachments(comment_id)`); } catch {}
        
        console.log('Database initialized successfully!');
    } catch (err) {
        console.error('Database init error:', err);
    }
}

function authenticateToken(req, res, next) {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'No token provided' });

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        if (process.env.BIMCHAT_TEAM_ACCESS==='1') return require('./team-access/gate.cjs').middleware(rawPool,req,res,next);
        next();
    });
}

// Optional synthetic-only ownership module; no change when disabled.
if (process.env.BIMCHAT_SYNTHETIC_ONLINE === '1') {
    require('./synthetic-ownership/install.cjs')({ app, express, pool, authenticateToken, expectedDatabase: process.env.BIMCHAT_SYNTHETIC_DATABASE, environmentId: process.env.BIMCHAT_SYNTHETIC_ENVIRONMENT_ID });
}

// ==================== FRAGMENTS CONVERSION (worker thread) ====================

function startFragConversion(fileId, ifcR2Key) {
    if (ownershipEnabled) return runCoordinatedFragConversion(fileId, ifcR2Key);
    if (!ifcR2Key) return;

    pool.query(`UPDATE revit_files SET frag_status='pending', frag_error=NULL WHERE id=$1`, [fileId])
        .catch(e => console.error('frag pending set error:', e.message));

    const worker = new Worker(require('path').join(__dirname, 'fragWorker.js'), {
        workerData: { fileId, ifcR2Key }
    });

    worker.on('message', async (msg) => {
        try {
            if (msg && msg.ok) {
                await pool.query(
                    `UPDATE revit_files SET frag_r2_key=$1, frag_status='ready', frag_error=NULL WHERE id=$2`,
                    [msg.fragKey, fileId]
                );
                console.log(`✅ Fragments ready for file ${fileId}: ${msg.fragKey}`);
            } else {
                const err = msg ? msg.error : 'unknown';
                await pool.query(
                    `UPDATE revit_files SET frag_status='error', frag_error=$1 WHERE id=$2`,
                    [err, fileId]
                );
                console.error(`❌ Fragments conversion failed for file ${fileId}: ${err}`);
            }
        } catch (e) { console.error('frag db update error:', e.message); }
    });

    worker.on('error', async (err) => {
        console.error('frag worker error:', err.message);
        try {
            await pool.query(`UPDATE revit_files SET frag_status='error', frag_error=$1 WHERE id=$2`,
                [err.message, fileId]);
        } catch {}
    });

    worker.on('exit', (code) => {
        if (code !== 0) console.error(`frag worker exited code ${code} for file ${fileId}`);
    });
}

async function runCoordinatedFragConversion(fileId, ifcR2Key, db=pool) {
    if (!ifcR2Key) throw new Error('OWNERSHIP_WORKER_INPUT_REQUIRED');
    // The route's durable storage reservation remains started until the worker
    // exits and this catalog write commits. Message-only success is insufficient.
    await db.query("UPDATE revit_files SET frag_status='pending', frag_error=NULL WHERE id=$1", [fileId]);
    const result = await require('./scoped-api-v11/worker-lifecycle.cjs').run(() =>
        new Worker(require('path').join(__dirname, 'fragWorker.js'), {workerData:{fileId,ifcR2Key,ownershipCoordinated:true}}));
    await db.query("UPDATE revit_files SET frag_r2_key=$1, frag_status='ready', frag_error=NULL WHERE id=$2", [result.fragKey,fileId]);
}

// ==================== AUTH ROUTES ====================

app.post('/auth/register', async (req, res) => {
    try {
        const { email, full_name, password, role } = req.body;
        const fullName = full_name;
        const userRole = role || 'BIM Specialist';
        const passwordHash = await bcrypt.hash(password, 10);

        const result = await pool.query(
            'INSERT INTO users (email, full_name, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id, email, full_name, role',
            [email.toLowerCase(), fullName, passwordHash, userRole]
        );

        const token = jwt.sign(
            { id: result.rows[0].id, email: result.rows[0].email },
            process.env.JWT_SECRET,
            { expiresIn: '30d' }
        );

        res.json({
            token,
            email: result.rows[0].email,
            fullName: result.rows[0].full_name,
            role: result.rows[0].role
        });
    } catch (err) {
        if (err.code === '23505') {
            res.status(400).json({ error: 'Email already exists' });
        } else {
            res.status(500).json({ error: err.message });
        }
    }
});

app.post('/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const result = await pool.query(
            'SELECT * FROM users WHERE email = $1',
            [email.toLowerCase()]
        );

        if (result.rows.length === 0)
            return res.status(401).json({ error: 'Invalid email or password' });

        const user = result.rows[0];
        const validPassword = await bcrypt.compare(password, user.password_hash);

        if (!validPassword)
            return res.status(401).json({ error: 'Invalid email or password' });

        const token = jwt.sign(
            { id: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: '30d' }
        );

        res.json({
            token,
            email: user.email,
            fullName: user.full_name,
            role: user.role || 'BIM Specialist'
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/auth/verify', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT id, email, full_name, role FROM users WHERE email = $1',
            [req.user.email]
        );

        if (result.rows.length === 0)
            return res.status(404).json({ error: 'User not found' });

        const user = result.rows[0];
        res.json({
            valid: true,
            email: user.email,
            fullName: user.full_name,
            role: user.role || 'BIM Specialist'
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/auth/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;
        
        if (!email) {
            return res.status(400).json({ error: 'Email is required' });
        }

        const userResult = await pool.query(
            'SELECT * FROM users WHERE email = $1',
            [email.toLowerCase()]
        );

        if (userResult.rows.length === 0) {
            return res.json({ success: true, message: 'If the email exists, a reset code was sent' });
        }

        const token = crypto.randomBytes(32).toString('hex');
        const code = parseInt(token.substring(0, 6), 16).toString().substring(0, 6).padStart(6, '0');
        const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

        await pool.query(
            `INSERT INTO password_resets (email, token, expires_at) VALUES ($1, $2, $3)`,
            [email.toLowerCase(), token, expiresAt]
        );

        if (process.env.RESEND_API_KEY) {
            try {
                await resend.emails.send({
                    from: 'BIM Chat <onboarding@resend.dev>',
                    to: email,
                    subject: 'BIM Chat - Password Reset Code',
                    html: `
                        <div style="font-family: Arial, sans-serif; max-width: 500px; margin: 0 auto;">
                            <h2 style="color: #2B579A;">Password Reset Request</h2>
                            <p>Your password reset code is:</p>
                            <div style="font-size: 32px; font-weight: bold; letter-spacing: 5px; color: #2B579A; background: #f0f4ff; padding: 20px; text-align: center; border-radius: 8px; margin: 20px 0;">
                                ${code}
                            </div>
                            <p>This code expires in 1 hour.</p>
                            <p style="color: #888; font-size: 12px;">If you didn't request this, ignore this email.</p>
                        </div>
                    `
                });
                console.log(`✅ Reset code sent to ${email}`);
            } catch (emailErr) {
                console.error('Email send error:', emailErr);
                return res.status(500).json({ error: 'Failed to send email' });
            }
        } else {
            console.log(`⚠️ Reset code for ${email}: ${code} (email not configured)`);
        }

        res.json({ success: true, message: 'Reset code sent to your email' });
    } catch (err) {
        console.error('Forgot password error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/auth/reset-password', async (req, res) => {
    try {
        const { token, new_password } = req.body;
 
        if (!token || !new_password) {
            return res.status(400).json({ error: 'Code and new password are required' });
        }
 
        if (new_password.length < 6) {
            return res.status(400).json({ error: 'Password must be at least 6 characters' });
        }
 
        let resetRecord = null;
 
        let resetResult = await pool.query(
            `SELECT * FROM password_resets 
             WHERE token = $1 AND used = FALSE AND expires_at > NOW()
             ORDER BY created_at DESC LIMIT 1`,
            [token]
        );
 
        if (resetResult.rows.length > 0) {
            resetRecord = resetResult.rows[0];
        } else {
            const allTokens = await pool.query(
                `SELECT * FROM password_resets 
                 WHERE used = FALSE AND expires_at > NOW()
                 ORDER BY created_at DESC`
            );
 
            for (const row of allTokens.rows) {
                const code = parseInt(row.token.substring(0, 6), 16).toString().substring(0, 6).padStart(6, '0');
                if (code === token) {
                    resetRecord = row;
                    break;
                }
            }
        }
 
        if (!resetRecord) {
            return res.status(400).json({ error: 'Invalid or expired reset code' });
        }
 
        const email = resetRecord.email;
        const passwordHash = await bcrypt.hash(new_password, 10);
 
        await pool.query(
            'UPDATE users SET password_hash = $1 WHERE email = $2',
            [passwordHash, email]
        );
 
        await pool.query(
            'UPDATE password_resets SET used = TRUE WHERE id = $1',
            [resetRecord.id]
        );
 
        console.log(`✅ Password reset successful for ${email}`);
 
        res.json({ success: true, message: 'Password reset successfully' });
    } catch (err) {
        console.error('Reset password error:', err);
        res.status(500).json({ error: 'Failed to reset password' });
    }
});

// ==================== BIMCHAT DRIVE ROUTES ====================

app.get('/drive/test', authenticateToken, async (req, res) => {
    if (!b2Client) {
        return res.status(503).json({ 
            success: false, 
            error: 'B2 not configured. Check B2_KEY_ID, B2_APPLICATION_KEY, B2_BUCKET_NAME, B2_ENDPOINT env vars.' 
        });
    }
    res.json({ 
        success: true, 
        message: 'BIMChat Drive is ready',
        bucket: process.env.B2_BUCKET_NAME,
        endpoint: process.env.B2_ENDPOINT
    });
});

app.get('/drive/files/:projectId', authenticateToken, async (req, res) => {
    try {
        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.projectId, req.user.email]
        );
        if (memberCheck.rows.length === 0) {
            return res.status(403).json({ error: 'Not a member of this project' });
        }

        const result = await pool.query(
            `SELECT cf.*, fl.locked_by, fl.locked_by_name, fl.locked_at
             FROM cloud_files cf
             LEFT JOIN file_locks fl ON fl.cloud_file_id = cf.id
             WHERE cf.project_id = $1
             ORDER BY cf.relative_path ASC`,
            [req.params.projectId]
        );

        let files = await require('./archive-folders/legacy-guard.cjs').filter(pool, Number(req.params.projectId), req.user.email, result.rows);
        if (process.env.BIMCHAT_TEAM_ACCESS==='1') files = files.filter(f=>req.teamDownload(f.relative_path));

        if (b2Client) {
            await Promise.all(files.map(async (f) => {
                try {
                    const command = new GetObjectCommand({
                        Bucket: process.env.B2_BUCKET_NAME,
                        Key: f.b2_key
                    });
                    f.download_url = await getSignedUrl(b2Client, command, { expiresIn: 3600 });
                } catch (e) {
                    f.download_url = null;
                }
            }));
        }

        res.json(files);
    } catch (err) {
        console.error('List files error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/drive/files/upload-url', authenticateToken, async (req, res) => {
    try {
        if (!b2Client) return res.status(503).json({ error: 'B2 not configured' });

        const { projectId, relativePath, fileName, fileSize } = req.body;
        if (!projectId || !relativePath || !fileName) {
            return res.status(400).json({ error: 'projectId, relativePath, and fileName are required' });
        }

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [projectId, req.user.email]
        );
        if (memberCheck.rows.length === 0) {
            return res.status(403).json({ error: 'Not a member of this project' });
        }

        if (ownershipUploads) {
            const scoped = await ownershipUploads.issue(pool, req);
            if (scoped) return res.json(scoped);
        }
        const b2Key = `project-${projectId}/${relativePath.replace(/^\/+/, '')}`;

        const command = new PutObjectCommand({
            Bucket: process.env.B2_BUCKET_NAME,
            Key: b2Key,
            ContentType: 'application/octet-stream'
        });

        const uploadUrl = await getSignedUrl(b2Client, command, { expiresIn: 3600 });

        res.json({
            success: true,
            uploadUrl,
            b2Key,
            expiresIn: 3600
        });
    } catch (err) {
        console.error('Upload URL error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/drive/files/confirm-upload', authenticateToken, async (req, res) => {
    try {
        const { projectId, relativePath, fileName, b2Key, fileSize, comment } = req.body;
        if (!projectId || !relativePath || !fileName || !b2Key) {
            return res.status(400).json({ error: 'Missing required fields' });
        }

        if (ownershipUploads) {
            if (req.body.confirmProtocol === 2 && String(b2Key).startsWith('direct-upload/')) {
                const result = await ownershipUploads.confirmManaged(req);
                if(result.body.publicationState==='staged')res.locals.catalogDeferred=true;
                return res.status(result.status).json(result.body);
            }
            const scoped = await ownershipUploads.confirm(pool, req);
            if (scoped) return res.json(scoped);
        }
        const existing = await pool.query(
            `SELECT * FROM cloud_files WHERE project_id = $1 AND relative_path = $2`,
            [projectId, relativePath]
        );

        if (existing.rows.length > 0) {
            const cloudFile = existing.rows[0];
            const newVersion = cloudFile.current_version + 1;

            await pool.query(
                `INSERT INTO file_versions (cloud_file_id, version, b2_key, file_size, uploaded_by, comment)
                 VALUES ($1, $2, $3, $4, $5, $6)`,
                [cloudFile.id, cloudFile.current_version, cloudFile.b2_key, cloudFile.file_size, cloudFile.uploaded_by, null]
            );

            await pool.query(
                `UPDATE cloud_files SET b2_key = $1, file_size = $2, current_version = $3, 
                 uploaded_by = $4, last_modified = NOW()
                 WHERE id = $5`,
                [b2Key, fileSize, newVersion, req.user.email, cloudFile.id]
            );

            res.json({ 
                success: true, 
                fileId: cloudFile.id, 
                version: newVersion,
                message: `Version ${newVersion} uploaded`
            });
        } else {
            const result = await pool.query(
                `INSERT INTO cloud_files (project_id, file_name, relative_path, b2_key, file_size, uploaded_by)
                 VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
                [projectId, fileName, relativePath, b2Key, fileSize, req.user.email]
            );

            res.json({ 
                success: true, 
                fileId: result.rows[0].id, 
                version: 1,
                message: 'File uploaded'
            });
        }
    } catch (err) {
        console.error('Confirm upload error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.get('/drive/files/:fileId/download-url', authenticateToken, async (req, res) => {
    try {
        if (!b2Client) return res.status(503).json({ error: 'B2 not configured' });

        const fileResult = await pool.query(
            `SELECT cf.*, p.id as project_id FROM cloud_files cf
             JOIN projects p ON p.id = cf.project_id
             WHERE cf.id = $1`,
            [req.params.fileId]
        );

        if (fileResult.rows.length === 0) {
            return res.status(404).json({ error: 'File not found' });
        }

        const file = fileResult.rows[0];

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [file.project_id, req.user.email]
        );
        if (memberCheck.rows.length === 0) {
            return res.status(403).json({ error: 'Not a member of this project' });
        }

        const ownershipDownload = await require('./product-ownership-download.cjs')(pool, file);
        if (ownershipDownload) {
            res.set('Cache-Control', 'no-store');
            return res.status(ownershipDownload.status).json({ error: ownershipDownload.error });
        }

        const command = new GetObjectCommand({
            Bucket: process.env.B2_BUCKET_NAME,
            Key: file.b2_key
        });

        const downloadUrl = await getSignedUrl(b2Client, command, { expiresIn: 3600 });

        res.json({
            success: true,
            downloadUrl,
            fileName: file.file_name,
            fileSize: file.file_size,
            version: file.current_version
        });
    } catch (err) {
        console.error('Download URL error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/drive/files/:fileId/lock', authenticateToken, async (req, res) => {
    try {
        const { machineName } = req.body;

        const userResult = await pool.query('SELECT full_name FROM users WHERE email = $1', [req.user.email]);
        const fullName = userResult.rows[0]?.full_name || req.user.email;

        const expiresAt = new Date(Date.now() + 30 * 60 * 1000);

        const result = await pool.query(
            `INSERT INTO file_locks (cloud_file_id, locked_by, locked_by_name, machine_name, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (cloud_file_id) DO UPDATE SET
                heartbeat_at = NOW(),
                expires_at = $5
                WHERE file_locks.locked_by = $2
             RETURNING *`,
            [req.params.fileId, req.user.email, fullName, machineName || null, expiresAt]
        );

        if (result.rows.length === 0) {
            const existingLock = await pool.query(
                `SELECT * FROM file_locks WHERE cloud_file_id = $1`,
                [req.params.fileId]
            );
            return res.status(409).json({ 
                error: 'File is locked by another user',
                lockedBy: existingLock.rows[0]?.locked_by,
                lockedByName: existingLock.rows[0]?.locked_by_name,
                lockedAt: existingLock.rows[0]?.locked_at
            });
        }

        console.log(`🔒 File ${req.params.fileId} locked by ${req.user.email}`);
        res.json({ success: true, lock: result.rows[0] });
    } catch (err) {
        console.error('Lock error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/drive/files/:fileId/unlock', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            `DELETE FROM file_locks WHERE cloud_file_id = $1 AND locked_by = $2 RETURNING *`,
            [req.params.fileId, req.user.email]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'No lock found for this user' });
        }

        console.log(`🔓 File ${req.params.fileId} unlocked by ${req.user.email}`);
        res.json({ success: true, message: 'File unlocked' });
    } catch (err) {
        console.error('Unlock error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/drive/files/:fileId/heartbeat', authenticateToken, async (req, res) => {
    try {
        const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
        const result = await pool.query(
            `UPDATE file_locks SET heartbeat_at = NOW(), expires_at = $1
             WHERE cloud_file_id = $2 AND locked_by = $3
             RETURNING *`,
            [expiresAt, req.params.fileId, req.user.email]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'No active lock' });
        }

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/drive/files/:fileId/lock-status', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT * FROM file_locks WHERE cloud_file_id = $1`,
            [req.params.fileId]
        );

        if (result.rows.length === 0) {
            return res.json({ locked: false });
        }

        const lock = result.rows[0];
        const isMe = lock.locked_by === req.user.email;

        res.json({
            locked: true,
            lockedBy: lock.locked_by,
            lockedByName: lock.locked_by_name,
            lockedAt: lock.locked_at,
            isMe
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/drive/files/:fileId/versions', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT * FROM file_versions WHERE cloud_file_id = $1 ORDER BY version DESC`,
            [req.params.fileId]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/drive/files/:fileId', authenticateToken, async (req, res) => {
    try {
        const fileResult = await pool.query(
            `SELECT cf.*, p.id as project_id FROM cloud_files cf
             JOIN projects p ON p.id = cf.project_id WHERE cf.id = $1`,
            [req.params.fileId]
        );

        if (fileResult.rows.length === 0) {
            return res.status(404).json({ error: 'File not found' });
        }

        const file = fileResult.rows[0];

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [file.project_id, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager') {
            return res.status(403).json({ error: 'Only BIM Manager can delete files' });
        }

        if (b2Client) {
            try {
                await b2Client.send(new DeleteObjectCommand({
                    Bucket: process.env.B2_BUCKET_NAME,
                    Key: file.b2_key
                }));
            } catch (b2Err) {
                console.error('B2 delete error:', b2Err);
            }
        }

        await pool.query('DELETE FROM cloud_files WHERE id = $1', [req.params.fileId]);

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== PROJECT ROUTES ====================

app.get('/projects', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT DISTINCT p.*, 
                   u.email as creator_email,
                   u.full_name as creator_name,
                   pm.role as my_role,
                   (SELECT COUNT(*) FROM project_members WHERE project_id = p.id) as member_count,
                   (SELECT COUNT(*) FROM tasks WHERE project_name = p.name) as task_count
            FROM projects p
            LEFT JOIN users u ON p.created_by = u.id
            LEFT JOIN project_members pm ON pm.project_id = p.id AND pm.user_email = $1
            WHERE pm.user_email = $1 OR u.email = $1
            ORDER BY p.created_at DESC
        `, [req.user.email]);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

async function lookupProjectByFile(req, res) {
    const guid = req.params.guid !== undefined ? req.params.guid : req.query.guid;
    if (typeof guid !== 'string' || !guid.trim() || guid.length > 256)
        return res.status(400).json({ error: 'A valid model guid is required' });
    try {
        const result = await pool.query(
            `SELECT p.*, rf.id as file_id, rf.file_name
             FROM revit_files rf
             JOIN projects p ON p.id = rf.project_id
             WHERE rf.revit_project_guid = $1
             LIMIT 1`,
            [guid]
        );

        if (result.rows.length === 0)
            return res.status(404).json({ error: 'No project linked to this file' });

        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
}

// The installed add-in uses the query form; register it before /projects/:id.
app.get('/projects/by-file', authenticateToken, lookupProjectByFile);

app.get('/projects/:id', authenticateToken, async (req, res) => {
    try {
        const projectResult = await pool.query(
            `SELECT p.*, u.email as creator_email, u.full_name as creator_name
             FROM projects p
             LEFT JOIN users u ON p.created_by = u.id
             WHERE p.id = $1`,
            [req.params.id]
        );

        if (projectResult.rows.length === 0)
            return res.status(404).json({ error: 'Project not found' });

        const membersResult = await pool.query(
            `SELECT pm.*, u.full_name
             FROM project_members pm
             LEFT JOIN users u ON u.email = pm.user_email
             WHERE pm.project_id = $1
             ORDER BY pm.added_at ASC`,
            [req.params.id]
        );

        const filesResult = await pool.query(
            `SELECT * FROM revit_files WHERE project_id = $1 ORDER BY linked_at DESC`,
            [req.params.id]
        );

        res.json({
            ...projectResult.rows[0],
            members: membersResult.rows,
            files: filesResult.rows
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/projects', authenticateToken, async (req, res) => {
    try {
        const { name, description, deadline } = req.body;
        if (!name) return res.status(400).json({ error: 'Project name is required' });

        const userResult = await pool.query('SELECT id FROM users WHERE email = $1', [req.user.email]);
        if (userResult.rows.length === 0) return res.status(404).json({ error: 'User not found' });
        const userId = userResult.rows[0].id;

        const projectResult = await pool.query(
            `INSERT INTO projects (name, description, deadline, created_by)
             VALUES ($1, $2, $3, $4) RETURNING *`,
            [name, description || null, deadline || null, userId]
        );

        const project = projectResult.rows[0];

        await pool.query(
            `INSERT INTO project_members (project_id, user_email, role)
             VALUES ($1, $2, $3)`,
            [project.id, req.user.email, 'BIM Manager']
        );

        res.json(project);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/projects/:id', authenticateToken, async (req, res) => {
    try {
        const { name, description, deadline, status } = req.body;

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can update project' });

        await pool.query(
            `UPDATE projects SET name = COALESCE($1, name), 
                description = COALESCE($2, description),
                deadline = COALESCE($3, deadline),
                status = COALESCE($4, status)
             WHERE id = $5`,
            [name, description, deadline, status, req.params.id]
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


app.delete('/projects/:id', authenticateToken, async (req, res) => {
    try {
        const projectId = req.params.id;

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [projectId, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can delete project' });

        // ---- Mblidh te gjithe celesat e storage (B2) PARA se te fshijme projektin ----
        // (DELETE FROM projects kaskadon rreshtat, ndaj duhet t'i lexojme tani.)
        const keys = new Set();

        if (b2Client) {
            try {
                // Web viewer exports: IFC + Fragments per cdo revit_file
                const rf = await pool.query(
                    `SELECT ifc_r2_key, frag_r2_key FROM revit_files WHERE project_id = $1 ${historyEnabled?'UNION SELECT v.ifc_key,v.frag_key FROM viewer_versions v JOIN revit_files f ON f.id=v.file_id WHERE f.project_id=$1':''}`,
                    [projectId]
                );
                for (const r of rf.rows) {
                    if (r.ifc_r2_key) keys.add(r.ifc_r2_key);
                    if (r.frag_r2_key) keys.add(r.frag_r2_key);
                }

                // BIMChat Drive: versioni aktual i cdo .rvt
                const cf = await pool.query(
                    `SELECT b2_key FROM cloud_files WHERE project_id = $1`,
                    [projectId]
                );
                for (const r of cf.rows) if (r.b2_key) keys.add(r.b2_key);

                // BIMChat Drive: versionet e vjetra
                const fv = await pool.query(
                    `SELECT fv.b2_key FROM file_versions fv
                     JOIN cloud_files cf ON cf.id = fv.cloud_file_id
                     WHERE cf.project_id = $1`,
                    [projectId]
                );
                for (const r of fv.rows) if (r.b2_key) keys.add(r.b2_key);
            } catch (collectErr) {
                console.error('Project delete: key collection error:', collectErr.message);
            }

            // Fshi cdo objekt nga B2 (best-effort: nje deshtim s'e ndalon fshirjen e projektit)
            let deleted = 0, failed = 0;
            for (const key of keys) {
                try {
                    await b2Client.send(new DeleteObjectCommand({
                        Bucket: process.env.B2_BUCKET_NAME,
                        Key: key
                    }));
                    deleted++;
                } catch (delErr) {
                    failed++;
                    console.error(`Project delete: failed to remove ${key}:`, delErr.message);
                }
            }
            console.log(`🗑️  Project ${projectId} storage cleanup: ${deleted} deleted, ${failed} failed (${keys.size} total)`);
        }

        // ---- Fshi projektin (DB kaskadon: members, revit_files, folders, conversations, messages, cloud_files, versions...) ----
        await pool.query('DELETE FROM projects WHERE id = $1', [projectId]);

        res.json({ success: true, storage_deleted: keys.size });
    } catch (err) {
        console.error('Delete project error:', err);
        res.status(500).json({ error: err.message });
    }
});

// ==================== PROJECT MEMBERS ====================

app.post('/projects/:id/members', authenticateToken, async (req, res) => {
    try {
        const { user_email, role } = req.body;
        if (!user_email) return res.status(400).json({ error: 'user_email is required' });

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can add members' });

        const userCheck = await pool.query('SELECT id FROM users WHERE email = $1', [user_email.toLowerCase()]);
        if (userCheck.rows.length === 0) return res.status(404).json({ error: 'User not found' });

        await pool.query(
            `INSERT INTO project_members (project_id, user_email, role)
             VALUES ($1, $2, $3)
             ON CONFLICT (project_id, user_email) DO UPDATE SET role = $3`,
            [req.params.id, user_email.toLowerCase(), role || 'BIM Specialist']
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/projects/:id/members/:email', authenticateToken, async (req, res) => {
    try {
        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can remove members' });

        await pool.query(
            `DELETE FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.params.email.toLowerCase()]
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/projects/:id/members/:email', authenticateToken, async (req, res) => {
    try {
        const { role } = req.body;

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (memberCheck.rows.length === 0 || memberCheck.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can change roles' });

        await pool.query(
            `UPDATE project_members SET role = $1 WHERE project_id = $2 AND user_email = $3`,
            [role, req.params.id, req.params.email.toLowerCase()]
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== REVIT FILES ====================

app.post('/projects/:id/link-file', authenticateToken, async (req, res) => {
    try {
        const { file_name, file_path, revit_project_guid } = req.body;
        if (!file_name) return res.status(400).json({ error: 'file_name is required' });

        const memberCheck = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (memberCheck.rows.length === 0)
            return res.status(403).json({ error: 'You are not a member of this project' });

        const result = await pool.query(
            `INSERT INTO revit_files (project_id, file_name, file_path, revit_project_guid, linked_by)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (revit_project_guid) 
             DO UPDATE SET project_id = $1, file_path = $3, linked_by = $5
             RETURNING id`,
            [req.params.id, file_name, file_path || null, revit_project_guid || null, req.user.email]
        );

        res.json({ success: true, file_id: result.rows[0].id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/projects/by-file/:guid', authenticateToken, lookupProjectByFile);

app.delete('/revit-files/:id', authenticateToken, async (req, res) => {
    try {
        await pool.query('DELETE FROM revit_files WHERE id = $1', [req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== PROJECT FOLDERS (nendarjet) ====================

// Listo te gjitha nendarjet e nje projekti (peme: parent_id = NULL eshte niveli 1)
app.get('/projects/:id/folders', authenticateToken, async (req, res) => {
    try {
        const pm = await pool.query(
            `SELECT 1 FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (pm.rows.length === 0) return res.status(403).json({ error: 'Not a member of this project' });

        const result = await pool.query(
            `SELECT id, project_id, parent_id, name, created_by, created_at
             FROM project_folders WHERE project_id = $1
             ORDER BY parent_id NULLS FIRST, name ASC`,
            [req.params.id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Krijo nje nendarje (vetem BIM Manager). Body: { name, parent_id }
app.post('/projects/:id/folders', authenticateToken, async (req, res) => {
    try {
        const { name, parent_id } = req.body;
        if (!name || !name.trim()) return res.status(400).json({ error: 'name is required' });

        const pm = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [req.params.id, req.user.email]
        );
        if (pm.rows.length === 0)
            return res.status(403).json({ error: 'Not a member of this project' });

        // Kufizo ne 2 nivele: nese ka parent, parent-i s'duhet te kete vete parent.
        if (parent_id) {
            const parent = await pool.query(
                `SELECT parent_id FROM project_folders WHERE id = $1 AND project_id = $2`,
                [parent_id, req.params.id]
            );
            if (parent.rows.length === 0)
                return res.status(400).json({ error: 'Parent folder not found' });
            if (parent.rows[0].parent_id !== null)
                return res.status(400).json({ error: 'Maximum 2 levels allowed' });
        }

        const result = await pool.query(
            `INSERT INTO project_folders (project_id, parent_id, name, created_by)
             VALUES ($1, $2, $3, $4) RETURNING *`,
            [req.params.id, parent_id || null, name.trim(), req.user.email]
        );
        res.json({ success: true, folder: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Riemerto nje nendarje (vetem BIM Manager). Body: { name }
app.put('/folders/:id', authenticateToken, async (req, res) => {
    try {
        const { name } = req.body;
        if (!name || !name.trim()) return res.status(400).json({ error: 'name is required' });

        const fr = await pool.query(`SELECT project_id FROM project_folders WHERE id = $1`, [req.params.id]);
        if (fr.rows.length === 0) return res.status(404).json({ error: 'Folder not found' });

        const pm = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0 || pm.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can rename folders' });

        await pool.query(`UPDATE project_folders SET name = $1 WHERE id = $2`, [name.trim(), req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Fshi nje nendarje (vetem BIM Manager). Fshin edhe nen-folderat (CASCADE).
// Files brenda saj s'fshihen — folder_id behet NULL (ON DELETE SET NULL).
app.delete('/folders/:id', authenticateToken, async (req, res) => {
    try {
        const fr = await pool.query(`SELECT project_id FROM project_folders WHERE id = $1`, [req.params.id]);
        if (fr.rows.length === 0) return res.status(404).json({ error: 'Folder not found' });

        const pm = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0 || pm.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can delete folders' });

        await pool.query(`DELETE FROM project_folders WHERE id = $1`, [req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Cakto (ose hiq) folderin e nje revit_file. Body: { folder_id }  (null = pa folder)
// Thirret nga add-in kur Revit ruan modelin ne nje folder (jo nga web).
app.put('/revit-files/:id/folder', authenticateToken, async (req, res) => {
    try {
        const { folder_id } = req.body;

        const fr = await pool.query(`SELECT project_id FROM revit_files WHERE id = $1`, [req.params.id]);
        if (fr.rows.length === 0) return res.status(404).json({ error: 'File not found' });

        const pm = await pool.query(
            `SELECT role FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0 || pm.rows[0].role !== 'BIM Manager')
            return res.status(403).json({ error: 'Only BIM Manager can assign folders' });

        if (folder_id) {
            const fol = await pool.query(
                `SELECT 1 FROM project_folders WHERE id = $1 AND project_id = $2`,
                [folder_id, fr.rows[0].project_id]
            );
            if (fol.rows.length === 0)
                return res.status(400).json({ error: 'Folder not in this project' });
        }

        await pool.query(`UPDATE revit_files SET folder_id = $1 WHERE id = $2`,
            [folder_id || null, req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

const versions = require('./team-access/versions.cjs');
let refreshRegister
const historyEnabled = process.env.BIMCHAT_TEAM_ACCESS==='1';
app.get('/web-export/:fileId/versions', authenticateToken, async (req,res)=>{
    if(!historyEnabled)return res.sendStatus(404);
    try {
        const items=await versions.list(pool,req.params.fileId,req.user.email);
        res.set('Cache-Control','private, no-store').json({items});
    } catch { res.status(503).json({error:'Version history unavailable'}); }
});

// ==================== WEB EXPORT (IFC -> R2 + element_mapping + Fragments) ====================
app.get('/element-mapping/:fileId/resolve', authenticateToken, async (req, res) => {
    try {
        const { guid } = req.query;
        if (!guid) return res.status(400).json({ error: 'guid is required' });
 
        const r = await pool.query(
            req.query.version===undefined ? 'SELECT element_id, element_name FROM element_mapping WHERE file_id=$1 AND ifc_guid=$2 LIMIT 1'
            : 'SELECT element_id, element_name FROM viewer_elements WHERE file_id=$1 AND ifc_guid=$2 AND version=$3 LIMIT 1',
            req.query.version===undefined ? [req.params.fileId,guid] : [req.params.fileId,guid,versions.parse(req.query.version)]
        );
 
        if (r.rows.length === 0) return res.json({ found: false });
 
        res.json({
            found: true,
            elementId: Number(r.rows[0].element_id),
            elementName: r.rows[0].element_name
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

//  Perkthimi i KUNDERT: element_id -> ifc_guid (per web highlight).
// ============================================================
 
app.get('/element-mapping/:fileId/by-element', authenticateToken, async (req, res) => {
    try {
        const { elementId } = req.query;
        if (!elementId) return res.status(400).json({ error: 'elementId is required' });
 
        const r = await pool.query(
            req.query.version===undefined ? 'SELECT ifc_guid, element_name FROM element_mapping WHERE file_id=$1 AND element_id=$2 LIMIT 1'
            : 'SELECT ifc_guid, element_name FROM viewer_elements WHERE file_id=$1 AND element_id=$2 AND version=$3 LIMIT 1',
            req.query.version===undefined ? [req.params.fileId,parseInt(elementId)] : [req.params.fileId,parseInt(elementId),versions.parse(req.query.version)]
        );
 
        if (r.rows.length === 0) return res.json({ found: false });
 
        res.json({
            found: true,
            ifcGuid: r.rows[0].ifc_guid,
            elementName: r.rows[0].element_name
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Jep nje presigned PUT URL per te ngarkuar IFC-ne direkt te R2.
app.post('/web-export/:fileId/upload-url', authenticateToken, async (req, res) => {
    try {
        if (!b2Client) return res.status(503).json({ error: 'Storage not configured' });
        const fileId = parseInt(req.params.fileId);

        const fr = await pool.query(`SELECT project_id FROM revit_files WHERE id = $1`, [fileId]);
        if (fr.rows.length === 0) return res.status(404).json({ error: 'File not found' });

        const pm = await pool.query(
            `SELECT 1 FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0) return res.status(403).json({ error: 'Not a member of this project' });

        const r2Key = `web-ifc/file-${fileId}/${crypto.randomUUID()}/model.ifc`;
        const command = new PutObjectCommand({
            Bucket: process.env.B2_BUCKET_NAME,
            Key: r2Key,
            ContentType: 'application/octet-stream'
        });
        const uploadUrl = await getSignedUrl(b2Client, command, { expiresIn: 3600 });

        res.json({ success: true, uploadUrl, r2Key });
    } catch (err) {
        console.error('web-export upload-url error:', err);
        res.status(500).json({ error: err.message });
    }
});

// Konfirmon ngarkimin: ruan ifc_r2_key + zevendeson element_mapping + nis konvertimin Fragments.
// Body: { r2Key, mapping: [ { elementId, ifcGuid, name }, ... ] }
app.post('/web-export/:fileId/confirm', authenticateToken, async (req, res) => {
    try {
        const fileId = parseInt(req.params.fileId);
        const { r2Key, mapping } = req.body;
        const prefix = `web-ifc/file-${fileId}/`;
        const validKey = typeof r2Key === 'string' && r2Key.startsWith(prefix) &&
            /^(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\/)?model\.ifc$/.test(r2Key.slice(prefix.length));
        if (!validKey) return res.status(400).json({ error: 'Invalid IFC key for this model' });

        const fr = await pool.query(`SELECT project_id FROM revit_files WHERE id = $1`, [fileId]);
        if (fr.rows.length === 0) return res.status(404).json({ error: 'File not found' });

        const pm = await pool.query(
            `SELECT 1 FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0) return res.status(403).json({ error: 'Not a member of this project' });

        if (historyEnabled) {
            const save=db=>versions.publish(db,fileId,r2Key,Array.isArray(mapping)?mapping:[],req.user.email,
                (id,key)=>runCoordinatedFragConversion(id,key,db));
            const saved=ownershipEnabled ? await save(pool) : await require('./scoped-api-v11/coordinator.cjs').transaction(rawPool,save);
            // The Ownership bridge buffers res until COMMIT. Express keeps the
            // actual HTTP response on req.res, which emits finish after that commit.
            if(refreshRegister) (req.res || res).once('finish',()=>{
                if((req.res || res).statusCode < 400)setImmediate(refreshRegister)
            })
            return res.json({success:true,count:saved.mapped,version:saved.version,viewerReady:true});
        }
        if (r2Key) {
            await pool.query(
                `UPDATE revit_files SET ifc_r2_key = $1, ifc_uploaded_at = NOW() WHERE id = $2`,
                [r2Key, fileId]
            );
        }

        const map = Array.isArray(mapping) ? mapping : [];
        await pool.query(`DELETE FROM element_mapping WHERE file_id = $1`, [fileId]);

        if (map.length > 0) {
            const elIds = map.map(m => m.elementId);
            const guids = map.map(m => m.ifcGuid);
            const names = map.map(m => m.name || '');
            await pool.query(
                `INSERT INTO element_mapping (file_id, element_id, ifc_guid, element_name)
                 SELECT $1, * FROM unnest($2::bigint[], $3::text[], $4::text[])`,
                [fileId, elIds, guids, names]
            );
        }

        // Nis konvertimin Fragments ne sfond (fire-and-forget)
        const waitForViewer = ownershipEnabled || req.body.waitForViewer === true;
        if (waitForViewer) await runCoordinatedFragConversion(fileId, r2Key);
        else startFragConversion(fileId, r2Key);

        res.json({ success: true, count: map.length, viewerReady: waitForViewer });
    } catch (err) {
        console.error('web-export confirm error:', err);
        res.status(500).json({ error: err.message });
    }
});

// Statusi i konvertimit Fragments (viewer-i e kontrollon kete).
app.get('/web-export/:fileId/status', authenticateToken, async (req, res) => {
    try {
        const fr = await pool.query(
            `SELECT frag_status, frag_r2_key, frag_error, ifc_uploaded_at ${historyEnabled?', (SELECT version FROM viewer_versions v WHERE v.file_id=revit_files.id AND v.frag_key=revit_files.frag_r2_key) AS version':''} FROM revit_files WHERE id = $1`,
            [req.params.fileId]
        );
        if (fr.rows.length === 0) return res.status(404).json({ error: 'File not found' });
        const r = fr.rows[0];
        res.json({
            status: r.frag_status || 'none',   // none | pending | ready | error
            hasFrag: !!r.frag_r2_key, version:r.version,
            error: r.frag_error || null,
            ifcUploadedAt: r.ifc_uploaded_at || null
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Presigned GET URL per .frag (viewer-i e shkarkon nga ketu).
app.get('/web-export/:fileId/frag-url', authenticateToken, async (req, res) => {
    try {
        if (!b2Client) return res.status(503).json({ error: 'Storage not configured' });

        const fr = await pool.query(
            req.query.version===undefined ? 'SELECT project_id, frag_r2_key FROM revit_files WHERE id=$1'
            : 'SELECT f.project_id,v.frag_key AS frag_r2_key FROM viewer_versions v JOIN revit_files f ON f.id=v.file_id WHERE v.file_id=$1 AND v.version=$2',
            req.query.version===undefined ? [req.params.fileId] : [req.params.fileId,versions.parse(req.query.version)]
        );
        if (fr.rows.length === 0) return res.status(404).json({ error: 'File not found' });
        if (!fr.rows[0].frag_r2_key) return res.status(409).json({ error: 'Fragments not ready' });

        const pm = await pool.query(
            `SELECT 1 FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [fr.rows[0].project_id, req.user.email]
        );
        if (pm.rows.length === 0) return res.status(403).json({ error: 'Not a member of this project' });

        const command = new GetObjectCommand({
            Bucket: process.env.B2_BUCKET_NAME,
            Key: fr.rows[0].frag_r2_key
        });
        const downloadUrl = await getSignedUrl(b2Client, command, { expiresIn: 3600 });
        res.json({ success: true, downloadUrl });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== TASK ROUTES ====================

app.get('/tasks/:projectName', authenticateToken, async (req, res) => {
    try {
        const fileId = req.query.fileId;
        let query, params;

        if (fileId === 'project') {
            query = 'SELECT * FROM tasks WHERE project_name = $1 AND file_id IS NULL ORDER BY created_at ASC';
            params = [req.params.projectName];
        } else if (fileId) {
            query = 'SELECT * FROM tasks WHERE project_name = $1 AND file_id = $2 ORDER BY created_at ASC';
            params = [req.params.projectName, parseInt(fileId)];
        } else {
            query = 'SELECT * FROM tasks WHERE project_name = $1 ORDER BY created_at ASC';
            params = [req.params.projectName];
        }

        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/tasks', authenticateToken, async (req, res) => {
    try {
        const { id, project_name, description, assignee, created_by, element_id, element_name, view_name, status, file_id } = req.body;

        await pool.query(
            `INSERT INTO tasks (id, project_name, description, assignee, created_by, element_id, element_name, view_name, status, file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
            [id, project_name, description, assignee, created_by, element_id || -1, element_name || '', view_name || '', status || 'Open', file_id || null]
        );

        await pool.query(
            `INSERT INTO notifications (id, type, message, created_by, task_id, project_name)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [crypto.randomUUID(), 'NewTask', `${created_by} created new task: '${description}'`, created_by, id, project_name]
        );

        res.json({ success: true, id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/tasks/:id', authenticateToken, async (req, res) => {
    try {
        const { status, viewName, assignee } = req.body;

        await pool.query(
            (process.env.BIMCHAT_TEAM_ACCESS==='1' ? 'UPDATE tasks SET status = COALESCE($1,status), view_name = COALESCE($2,view_name), assignee = COALESCE($3,assignee) WHERE id = $4' : 'UPDATE tasks SET status = $1, view_name = $2, assignee = $3 WHERE id = $4'),
            [status, viewName, assignee, req.params.id]
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/tasks/:id', authenticateToken, async (req, res) => {
    try {
        await pool.query('DELETE FROM tasks WHERE id = $1', [req.params.id]);
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== COMMENT ROUTES ====================

app.get('/comments/:taskId', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM comments WHERE task_id = $1 ORDER BY created_at ASC',
            [req.params.taskId]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/comments', authenticateToken, async (req, res) => {
    try {
        const { id, task_id, author, text, project_name } = req.body;

        await pool.query(
            'INSERT INTO comments (id, task_id, author, text) VALUES ($1, $2, $3, $4)',
            [id, task_id, author, text]
        );

        await pool.query(
            `INSERT INTO notifications (id, type, message, created_by, task_id, project_name)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [crypto.randomUUID(), 'NewComment', `${author} commented: '${text}'`, author, task_id, project_name]
        );

        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== NOTIFICATION ROUTES ====================

app.get('/notifications/:projectName', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT * FROM notifications 
             WHERE project_name = $1 AND created_by != $2 AND ${process.env.BIMCHAT_TEAM_ACCESS==='1' ? "NOT EXISTS (SELECT 1 FROM bimchat_archive.notification_reads nr WHERE nr.email=lower($2) AND nr.notification_id=notifications.id::text)" : "is_read = FALSE"}
             ORDER BY created_at DESC`,
            [req.params.projectName, req.user.email]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/notifications/read/:projectName', authenticateToken, async (req, res) => {
    try {
        if (process.env.BIMCHAT_TEAM_ACCESS==='1') {
            await rawPool.query('INSERT INTO bimchat_archive.notification_reads(email,notification_id) SELECT lower($1),id::text FROM notifications WHERE project_name=$2 AND task_id::text=ANY($3::text[]) ON CONFLICT DO NOTHING',[req.user.email,req.params.projectName,req.visibleTaskIds]);
            return res.json({success:true});
        }
        await pool.query(
            'UPDATE notifications SET is_read = TRUE WHERE project_name = $1 AND created_by != $2',
            [req.params.projectName, req.user.email]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== MESSAGE ROUTES ====================

app.get('/messages/group/:projectName', authenticateToken, async (req, res) => {
    try {
        const fileId = req.query.fileId;
        let query, params;

        if (fileId === 'project') {
            query = `SELECT * FROM messages 
                     WHERE project_name = $1 AND receiver IS NULL AND file_id IS NULL
                     ORDER BY created_at ASC LIMIT 100`;
            params = [req.params.projectName];
        } else if (fileId) {
            query = `SELECT * FROM messages 
                     WHERE project_name = $1 AND receiver IS NULL AND file_id = $2
                     ORDER BY created_at ASC LIMIT 100`;
            params = [req.params.projectName, parseInt(fileId)];
        } else {
            query = `SELECT * FROM messages 
                     WHERE project_name = $1 AND receiver IS NULL 
                     ORDER BY created_at ASC LIMIT 100`;
            params = [req.params.projectName];
        }

        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/messages/private/:projectName/:otherUser', authenticateToken, async (req, res) => {
    try {
        const fileId = req.query.fileId;
        let fileFilter = '';
        let params = [req.params.projectName, req.user.email, req.params.otherUser];

        if (fileId === 'project') {
            fileFilter = 'AND file_id IS NULL';
        } else if (fileId) {
            fileFilter = 'AND file_id = $4';
            params.push(parseInt(fileId));
        }

        const query = `SELECT * FROM messages 
             WHERE project_name = $1 AND (
                (sender = $2 AND receiver = $3) OR 
                (sender = $3 AND receiver = $2)
             ) ${fileFilter}
             ORDER BY created_at ASC LIMIT 100`;

        const result = await pool.query(query, params);
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/messages', authenticateToken, async (req, res) => {
    try {
        const { id, project_name, message, receiver, element_id, element_name, file_id } = req.body;
        await pool.query(
            `INSERT INTO messages (id, project_name, sender, receiver, message, element_id, element_name, file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
            [id, project_name, req.user.email, receiver || null, message, element_id || -1, element_name || null, file_id || null]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/users/:projectName', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT email, full_name, role FROM users ORDER BY full_name ASC`
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== CHAT CONVERSATIONS (DM + Grupe) ====================

// Ndihmes: a eshte useri anetar i bisedes?
async function isConversationMember(conversationId, email) {
    const r = await pool.query(
        `SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_email = $2`,
        [conversationId, email]
    );
    return r.rows.length > 0;
}

// Krijo nje bisede (DM ose Grup).
app.post('/conversations', authenticateToken, async (req, res) => {
    try {
        const { project_id, type, name, level, folder_id, file_id, members } = req.body;
        const me = req.user.email;

        if (!project_id) return res.status(400).json({ error: 'project_id is required' });

        const convType = (type === 'dm') ? 'dm' : 'group';
        const convLevel = ['project', 'folder', 'model'].includes(level) ? level : 'project';

        const pm = await pool.query(
            `SELECT 1 FROM project_members WHERE project_id = $1 AND user_email = $2`,
            [project_id, me]
        );
        if (pm.rows.length === 0) return res.status(403).json({ error: 'Not a member of this project' });

        let folderId = null, fileId = null;
        if (convLevel === 'folder') {
            if (!folder_id) return res.status(400).json({ error: 'folder_id required for folder level' });
            const f = await pool.query(`SELECT 1 FROM project_folders WHERE id = $1 AND project_id = $2`, [folder_id, project_id]);
            if (f.rows.length === 0) return res.status(400).json({ error: 'Folder not in this project' });
            folderId = folder_id;
        } else if (convLevel === 'model') {
            if (!file_id) return res.status(400).json({ error: 'file_id required for model level' });
            const f = await pool.query(`SELECT 1 FROM revit_files WHERE id = $1 AND project_id = $2`, [file_id, project_id]);
            if (f.rows.length === 0) return res.status(400).json({ error: 'File not in this project' });
            fileId = file_id;
        }

        const memberList = Array.isArray(members) ? members.map(m => (m || '').toLowerCase()).filter(Boolean) : [];
        if (!memberList.includes(me.toLowerCase())) memberList.push(me.toLowerCase());
        const uniqueMembers = [...new Set(memberList)];

        if (convType === 'dm') {
            if (uniqueMembers.length !== 2)
                return res.status(400).json({ error: 'A DM needs exactly one other member' });

            const [a, b] = uniqueMembers;
            const existing = await pool.query(
                `SELECT c.id FROM conversations c
                 JOIN conversation_members m1 ON m1.conversation_id = c.id AND m1.user_email = $1
                 JOIN conversation_members m2 ON m2.conversation_id = c.id AND m2.user_email = $2
                 WHERE c.type = 'dm' AND c.project_id = $3 AND c.level = $4
                   AND COALESCE(c.folder_id, 0) = COALESCE($5, 0)
                   AND COALESCE(c.file_id, 0) = COALESCE($6, 0)
                 LIMIT 1`,
                [a, b, project_id, convLevel, folderId, fileId]
            );
            if (existing.rows.length > 0)
                return res.json({ success: true, conversation_id: existing.rows[0].id, existed: true });
        } else {
            if (!name || !name.trim()) return res.status(400).json({ error: 'Group name is required' });
        }

        const conv = await pool.query(
            `INSERT INTO conversations (project_id, type, name, level, folder_id, file_id, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [project_id, convType, convType === 'group' ? name.trim() : null, convLevel, folderId, fileId, me]
        );
        const conversationId = conv.rows[0].id;

        for (const email of uniqueMembers) {
            await pool.query(
                `INSERT INTO conversation_members (conversation_id, user_email)
                 VALUES ($1, $2) ON CONFLICT DO NOTHING`,
                [conversationId, email]
            );
        }

        res.json({ success: true, conversation_id: conversationId, conversation: conv.rows[0] });
    } catch (err) {
        console.error('Create conversation error:', err);
        res.status(500).json({ error: err.message });
    }
});

// Listo bisedat e nje projekti ku useri eshte anetar.
app.get('/conversations', authenticateToken, async (req, res) => {
    try {
        const { project_id } = req.query;
        if (!project_id) return res.status(400).json({ error: 'project_id is required' });

        const result = await pool.query(
            `SELECT c.*,
                    (SELECT array_agg(user_email) FROM conversation_members WHERE conversation_id = c.id) AS members,
                    (SELECT MAX(created_at) FROM messages WHERE conversation_id = c.id) AS last_message_at
             FROM conversations c
             JOIN conversation_members cm ON cm.conversation_id = c.id AND cm.user_email = $1
             WHERE c.project_id = $2
             ORDER BY last_message_at DESC NULLS LAST, c.created_at DESC`,
            [req.user.email, project_id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Mesazhet e nje bisede (vetem anetaret).
app.get('/conversations/:id/messages', authenticateToken, async (req, res) => {
    try {
        if (!await isConversationMember(req.params.id, req.user.email))
            return res.status(403).json({ error: 'Not a member of this conversation' });

        const result = await pool.query(
            `SELECT * FROM messages WHERE conversation_id = $1 ORDER BY created_at ASC LIMIT 200`,
            [req.params.id]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Dergo nje mesazh ne nje bisede (vetem anetaret).
app.post('/conversations/:id/messages', authenticateToken, async (req, res) => {
    try {
        if (!await isConversationMember(req.params.id, req.user.email))
            return res.status(403).json({ error: 'Not a member of this conversation' });

        const { message, element_id, element_name, file_id } = req.body;
        if (!message || !message.trim()) return res.status(400).json({ error: 'message is required' });

        const conv = await pool.query(
            `SELECT c.project_id, p.name AS project_name
             FROM conversations c JOIN projects p ON p.id = c.project_id
             WHERE c.id = $1`,
            [req.params.id]
        );
        if (conv.rows.length === 0) return res.status(404).json({ error: 'Conversation not found' });

        const id = crypto.randomUUID();
        await pool.query(
            `INSERT INTO messages (id, project_name, sender, receiver, message, element_id, element_name, file_id, conversation_id)
             VALUES ($1, $2, $3, NULL, $4, $5, $6, $7, $8)`,
            [id, conv.rows[0].project_name, req.user.email, message, element_id || -1, element_name || null, file_id || null, req.params.id]
        );

        res.json({ success: true, id });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Shto nje anetar (cdo anetar mund te shtoje - pa kufizime aksesi tani).
app.post('/conversations/:id/members', authenticateToken, async (req, res) => {
    try {
        if (!await isConversationMember(req.params.id, req.user.email))
            return res.status(403).json({ error: 'Not a member of this conversation' });

        const { user_email } = req.body;
        if (!user_email) return res.status(400).json({ error: 'user_email is required' });

        const u = await pool.query(`SELECT 1 FROM users WHERE email = $1`, [user_email.toLowerCase()]);
        if (u.rows.length === 0) return res.status(404).json({ error: 'User not found' });

        await pool.query(
            `INSERT INTO conversation_members (conversation_id, user_email)
             VALUES ($1, $2) ON CONFLICT DO NOTHING`,
            [req.params.id, user_email.toLowerCase()]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Largo nje anetar. Vetja mund te largohet gjithmone; krijuesi mund te largoje ke te doje.
app.delete('/conversations/:id/members/:email', authenticateToken, async (req, res) => {
    try {
        const target = req.params.email.toLowerCase();
        const me = req.user.email.toLowerCase();

        if (!await isConversationMember(req.params.id, req.user.email))
            return res.status(403).json({ error: 'Not a member of this conversation' });

        if (target !== me) {
            const conv = await pool.query(`SELECT created_by FROM conversations WHERE id = $1`, [req.params.id]);
            if (conv.rows.length === 0) return res.status(404).json({ error: 'Conversation not found' });
            if ((conv.rows[0].created_by || '').toLowerCase() !== me)
                return res.status(403).json({ error: 'Only the creator can remove other members' });
        }

        await pool.query(
            `DELETE FROM conversation_members WHERE conversation_id = $1 AND user_email = $2`,
            [req.params.id, target]
        );
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Convert message -> Task. Krijon nje task qe trashegon element + tekst nga mesazhi.
app.post('/tasks/from-message', authenticateToken, async (req, res) => {
    try {
        const { message_id, assignee, status } = req.body;
        if (!message_id) return res.status(400).json({ error: 'message_id is required' });

        const m = await pool.query(`SELECT * FROM messages WHERE id = $1`, [message_id]);
        if (m.rows.length === 0) return res.status(404).json({ error: 'Message not found' });
        const msg = m.rows[0];

        if (msg.conversation_id) {
            if (!await isConversationMember(msg.conversation_id, req.user.email))
                return res.status(403).json({ error: 'Not a member of this conversation' });
        }

        const taskId = crypto.randomUUID();
        await pool.query(
            `INSERT INTO tasks (id, project_name, description, assignee, created_by, element_id, element_name, view_name, status, file_id, source_message_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
            [taskId, msg.project_name, msg.message, assignee || null, req.user.email,
             msg.element_id || -1, msg.element_name || '', '', status || 'Open', msg.file_id || null, message_id]
        );

        await pool.query(
            `INSERT INTO notifications (id, type, message, created_by, task_id, project_name)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [crypto.randomUUID(), 'NewTask', `${req.user.email} created task from message: '${msg.message}'`, req.user.email, taskId, msg.project_name]
        );

        res.json({ success: true, id: taskId });
    } catch (err) {
        console.error('Convert message to task error:', err);
        res.status(500).json({ error: err.message });
    }
});

// ==================== ATTACHMENT ROUTES ====================

app.post('/attachments/upload', authenticateToken, (req, res) => {
    upload.single('file')(req, res, async (err) => {
        if (err) {
            if (err.code === 'LIMIT_FILE_SIZE') {
                return res.status(400).json({ error: 'File too large. Maximum size is 10 MB.' });
            }
            return res.status(400).json({ error: err.message });
        }

        if (!req.file) {
            return res.status(400).json({ error: 'No file uploaded' });
        }

        try {
            if (process.env.BIMCHAT_TEAM_ACCESS==='1') {
                req.attachmentParsed=true;
                await require('./team-access/gate.cjs').guard(rawPool,req);
            }
            const { message_id, task_id, comment_id } = req.body;
            const userEmail = req.user.email;

            const parentCount = [message_id, task_id, comment_id].filter(Boolean).length;
            if (parentCount > 1) {
                const resourceType = req.file.mimetype.startsWith('image/') ? 'image' : 'raw';
                await cloudinary.uploader.destroy(req.file.filename, { resource_type: resourceType });
                return res.status(400).json({ error: 'Attachment can belong to only one entity' });
            }

            const attachmentId = crypto.randomUUID();
            const ext = req.file.originalname.toLowerCase().substring(req.file.originalname.lastIndexOf('.'));
            const isImage = ['.jpg', '.jpeg', '.png', '.gif'].includes(ext);
            const resourceType = isImage ? 'image' : 'raw';
            const fileUrl = req.file.path;

            const result = await pool.query(
                `INSERT INTO attachments 
                    (id, user_email, file_url, file_name, file_type, file_size, 
                     cloudinary_public_id, resource_type, message_id, task_id, comment_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 RETURNING *`,
                [
                    attachmentId, userEmail, fileUrl, req.file.originalname,
                    req.file.mimetype, req.file.size, req.file.filename, resourceType,
                    message_id || null, task_id || null, comment_id || null
                ]
            );

            console.log(`✅ Attachment uploaded: ${req.file.originalname} by ${userEmail}`);
            res.status(201).json({ success: true, attachment: result.rows[0] });

        } catch (error) {
            console.error('Upload error:', error);
            if (req.file && req.file.filename) {
                try {
                    const resourceType = req.file.mimetype.startsWith('image/') ? 'image' : 'raw';
                    await cloudinary.uploader.destroy(req.file.filename, { resource_type: resourceType });
                } catch (cleanupErr) {
                    console.error('Cleanup error:', cleanupErr);
                }
            }
            res.status(500).json({ error: error.message });
        }
    });
});

app.get('/attachments/:id', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM attachments WHERE id = $1', [req.params.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Attachment not found' });
        res.json(result.rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/attachments/message/:messageId', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM attachments WHERE message_id = $1 ORDER BY created_at ASC',
            [req.params.messageId]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/attachments/task/:taskId', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM attachments WHERE task_id = $1 ORDER BY created_at ASC',
            [req.params.taskId]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/attachments/comment/:commentId', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM attachments WHERE comment_id = $1 ORDER BY created_at ASC',
            [req.params.commentId]
        );
        res.json(result.rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/attachments/:id', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM attachments WHERE id = $1', [req.params.id]);
        if (result.rows.length === 0) return res.status(404).json({ error: 'Attachment not found' });

        const attachment = result.rows[0];
        if (attachment.user_email !== req.user.email) {
            return res.status(403).json({ error: 'Not authorized to delete this attachment' });
        }

        try {
            await cloudinary.uploader.destroy(attachment.cloudinary_public_id, {
                resource_type: attachment.resource_type || 'image'
            });
        } catch (cloudErr) {
            console.error('Cloudinary delete error:', cloudErr);
        }

        await pool.query('DELETE FROM attachments WHERE id = $1', [req.params.id]);
        console.log(`🗑️  Attachment deleted: ${attachment.file_name} by ${req.user.email}`);
        res.json({ success: true, message: 'Attachment deleted' });
    } catch (err) {
        console.error('Delete error:', err);
        res.status(500).json({ error: err.message });
    }
});

// ==================== START SERVER ====================
const PORT = process.env.PORT || 3000;
const listen = () => app.listen(PORT, async () => {
    await initDB();
    if(historyEnabled)refreshRegister=require('./team-access/issue-history.cjs').start(rawPool,async Key=>{
        if(!/^web-ifc\/file-\d+\/[a-f0-9-]{36}\/model\.ifc$/.test(Key))throw Error('Unexpected IFC source')
        const obj=await b2Client.send(new GetObjectCommand({Bucket:process.env.B2_BUCKET_NAME,Key}),{abortSignal:AbortSignal.timeout(60000)})
        if(!obj.ContentLength||obj.ContentLength>134217728){obj.Body.destroy();throw Error('IFC size limit')}
        return obj.Body.transformToByteArray()
    })
    console.log(`BIM Chat API running on port ${PORT}`);
});

    if (!ownershipEnabled) listen();
    else {
        // Public review only; supplied through deployment review, never generated
        // or enrolled at startup. No permissive defaults or automatic migration.
        const reviewPath = process.env.BIMCHAT_OWNERSHIP_REVIEW_PATH;
        if (!reviewPath || !require('path').isAbsolute(reviewPath)) throw new Error('OWNERSHIP_REVIEW_FILE_REQUIRED');
        const reviewBytes = require('fs').readFileSync(reviewPath);
        if (reviewBytes.length > 131072) throw new Error('OWNERSHIP_REVIEW_TOO_LARGE');
        const review = JSON.parse(reviewBytes.toString('utf8'));
        require('./product-ownership.cjs')({enabled:true,app,jwt:authenticateToken,pool:rawPool,
            r2Client:b2Client,r2Commands:{HeadObjectCommand,GetObjectCommand,PutObjectCommand},bucket:process.env.B2_BUCKET_NAME,
            review,approvedDigest:process.env.BIMCHAT_OWNERSHIP_REVIEW_DIGEST,
            writerInventoryDigest:process.env.BIMCHAT_OWNERSHIP_WRITER_DIGEST})
            .then(listen).catch(() => { console.error('Ownership startup refused: review/configuration not ready.');process.exitCode=1;rawPool.end(); });
    }
