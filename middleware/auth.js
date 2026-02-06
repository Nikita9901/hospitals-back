const jwt = require('jsonwebtoken');
const config = require('../config');

/**
 * Middleware: проверяет Access Token в заголовке Authorization: Bearer <token>
 */
function authMiddleware(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Unauthorized', code: 'NO_TOKEN' });
    }
    const token = authHeader.split(' ')[1];
    try {
        const payload = jwt.verify(token, config.jwt.accessSecret);
        req.user = { id: payload.id };
        next();
    } catch (err) {
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ error: 'Access token expired', code: 'TOKEN_EXPIRED' });
        }
        return res.status(401).json({ error: 'Invalid token', code: 'INVALID_TOKEN' });
    }
}

module.exports = { authMiddleware };
