const { Pool } = require('pg');

const connectionString = process.env.POSTGRESQL_ADDON_URI || '';

const pool = new Pool({
    connectionString: connectionString,
    ssl: {
        rejectUnauthorized: false
    }
});

module.exports = pool;
