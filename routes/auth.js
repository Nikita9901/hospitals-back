const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const pool = require('../db');
const config = require('../config');

const ACCESS_EXPIRY = config.jwt.accessExpiry;
const REFRESH_DAYS = config.jwt.refreshExpiryDays;
const ACCESS_SECRET = config.jwt.accessSecret;
const REFRESH_SECRET = config.jwt.refreshSecret;

// Базовая валидация
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 8;

function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function generateRefreshToken() {
    return crypto.randomBytes(40).toString('hex');
}

function buildTokens(userId) {
    const accessToken = jwt.sign(
        { id: userId },
        ACCESS_SECRET,
        { expiresIn: ACCESS_EXPIRY }
    );
    const refreshToken = generateRefreshToken();
    const expiresAt = new Date(Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000);
    return { accessToken, refreshToken, expiresAt };
}

function parseExpiry(expiry) {
    const match = expiry && expiry.match(/^(\d+)([smhd])$/);
    if (!match) return 15 * 60; // default 15 min in seconds
    const n = parseInt(match[1], 10);
    const unit = match[2];
    const multipliers = { s: 1, m: 60, h: 3600, d: 86400 };
    return n * (multipliers[unit] || 60);
}

// Регистрация
router.post('/register', async (req, res) => {
    try {
        const { first_name, email, password } = req.body;
        if (!email || !emailRegex.test(email)) {
            return res.status(400).json({ error: 'Invalid email' });
        }
        if (!password || password.length < MIN_PASSWORD_LENGTH) {
            return res.status(400).json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` });
        }
        const hashedPassword = await bcrypt.hash(password, 12);
        await pool.query(
            'INSERT INTO public.users (first_name, email, password) VALUES ($1, $2, $3)',
            [first_name || null, email.trim().toLowerCase(), hashedPassword]
        );
        res.status(201).json({ message: 'User created' });
    } catch (err) {
        if (err.code === '23505') {
            return res.status(409).json({ error: 'User with this email already exists' });
        }
        res.status(400).json({ error: 'Registration failed' });
    }
});

// Логин — выдаём access + refresh
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password required' });
        }
        const user = await pool.query(
            'SELECT id, email, password, first_name FROM public.users WHERE email = $1',
            [email.trim().toLowerCase()]
        );
        if (!user.rows.length || !(await bcrypt.compare(password, user.rows[0].password))) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        const userId = user.rows[0].id;
        const { accessToken, refreshToken, expiresAt } = buildTokens(userId);
        const tokenHash = hashToken(refreshToken);
        await pool.query(
            'INSERT INTO public.refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
            [userId, tokenHash, expiresAt]
        );
        const expiresInSeconds = parseExpiry(ACCESS_EXPIRY);
        res.json({
            accessToken,
            refreshToken,
            expiresIn: expiresInSeconds,
            tokenType: 'Bearer',
            user: {
                id: user.rows[0].id,
                email: user.rows[0].email,
                first_name: user.rows[0].first_name,
            },
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Обновление access по refresh-токену (с ротацией refresh)
router.post('/refresh', async (req, res) => {
    try {
        const { refreshToken } = req.body;
        if (!refreshToken) {
            return res.status(400).json({ error: 'Refresh token required' });
        }
        const tokenHash = hashToken(refreshToken);
        const row = await pool.query(
            'SELECT id, user_id, expires_at FROM public.refresh_tokens WHERE token_hash = $1',
            [tokenHash]
        );
        if (!row.rows.length) {
            return res.status(401).json({ error: 'Invalid or revoked refresh token', code: 'REFRESH_INVALID' });
        }
        const { user_id, expires_at } = row.rows[0];
        if (new Date(expires_at) < new Date()) {
            await pool.query('DELETE FROM public.refresh_tokens WHERE token_hash = $1', [tokenHash]);
            return res.status(401).json({ error: 'Refresh token expired', code: 'REFRESH_EXPIRED' });
        }
        await pool.query('DELETE FROM public.refresh_tokens WHERE token_hash = $1', [tokenHash]);
        const { accessToken, refreshToken: newRefresh, expiresAt } = buildTokens(user_id);
        const newHash = hashToken(newRefresh);
        await pool.query(
            'INSERT INTO public.refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
            [user_id, newHash, expiresAt]
        );
        const expiresInSeconds = parseExpiry(ACCESS_EXPIRY);
        res.json({
            accessToken,
            refreshToken: newRefresh,
            expiresIn: expiresInSeconds,
            tokenType: 'Bearer',
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Refresh failed' });
    }
});

// Выход — инвалидация refresh-токена
router.post('/logout', async (req, res) => {
    try {
        const { refreshToken } = req.body;
        if (refreshToken) {
            const tokenHash = hashToken(refreshToken);
            await pool.query('DELETE FROM public.refresh_tokens WHERE token_hash = $1', [tokenHash]);
        }
        res.status(204).end();
    } catch (err) {
        res.status(204).end();
    }
});

// Опционально: выход из всех устройств (по access token, нужен auth middleware)
// Можно подключить отдельно: router.post('/logout-all', authMiddleware, ...)

module.exports = router;
