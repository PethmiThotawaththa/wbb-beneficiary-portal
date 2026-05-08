const express = require('express');
const router = express.Router();
const { protect } = require('../middleware/auth');
const pool = require('../config/database');

// Get user profile
router.get('/profile', protect, async (req, res) => {
    try {
        const query = 'SELECT id, nic, email, full_name, phone_number, address, date_of_birth, gender, role FROM users WHERE id = $1';
        const result = await pool.query(query, [req.user.id]);
        
        res.json({
            success: true,
            user: result.rows[0]
        });
    } catch (error) {
        console.error('Profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

// Update profile
router.put('/profile', protect, async (req, res) => {
    try {
        const { phone_number, address } = req.body;
        const query = 'UPDATE users SET phone_number = $1, address = $2 WHERE id = $3 RETURNING id, nic, email, full_name, phone_number, address';
        const result = await pool.query(query, [phone_number, address, req.user.id]);
        
        res.json({
            success: true,
            message: 'Profile updated successfully',
            user: result.rows[0]
        });
    } catch (error) {
        console.error('Update profile error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

module.exports = router;