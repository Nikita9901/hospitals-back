const express = require('express');
const router = express.Router();
const pool = require('../db'); // Подключаем базу

/* GET users listing. */
router.get('/', async (req, res) => {
  try {
    const result = await pool.query('SELECT id, first_name, last_name, country, phone_number, created_at, email FROM public.users ORDER BY id ASC');
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

module.exports = router;
