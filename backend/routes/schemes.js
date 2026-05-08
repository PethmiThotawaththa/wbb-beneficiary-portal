const express = require('express');
const router = express.Router();
const { protect } = require('../middleware/auth');
const pool = require('../config/database');

// Get all schemes
router.get('/', protect, async (req, res) => {
    try {
        const query = 'SELECT * FROM schemes';
        const result = await pool.query(query);
        
        res.json({
            success: true,
            schemes: result.rows
        });
    } catch (error) {
        console.error('Get schemes error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

// Get scheme by ID
router.get('/:id', protect, async (req, res) => {
    try {
        const query = 'SELECT * FROM schemes WHERE id = $1';
        const result = await pool.query(query, [req.params.id]);
        
        if (result.rows.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Scheme not found'
            });
        }
        
        res.json({
            success: true,
            scheme: result.rows[0]
        });
    } catch (error) {
        console.error('Get scheme error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

// Apply for scheme
router.post('/:id/apply', protect, async (req, res) => {
    try {
        const { documents, remarks } = req.body;
        const schemeId = req.params.id;
        const userId = req.user.id;
        
        const checkQuery = 'SELECT id FROM applications WHERE user_id = $1 AND scheme_id = $2';
        const checkResult = await pool.query(checkQuery, [userId, schemeId]);
        
        if (checkResult.rows.length > 0) {
            return res.status(400).json({
                success: false,
                message: 'You have already applied for this scheme'
            });
        }
        
        const insertQuery = `
            INSERT INTO applications (user_id, scheme_id, documents, remarks)
            VALUES ($1, $2, $3, $4)
            RETURNING id, application_date, status
        `;
        const result = await pool.query(insertQuery, [userId, schemeId, documents, remarks]);
        
        res.json({
            success: true,
            message: 'Application submitted successfully',
            application: result.rows[0]
        });
    } catch (error) {
        console.error('Apply scheme error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

// Get my applications
router.get('/my/applications', protect, async (req, res) => {
    try {
        const query = `
            SELECT a.*, s.scheme_name, s.scheme_code, s.benefits
            FROM applications a
            JOIN schemes s ON a.scheme_id = s.id
            WHERE a.user_id = $1
            ORDER BY a.application_date DESC
        `;
        const result = await pool.query(query, [req.user.id]);
        
        res.json({
            success: true,
            applications: result.rows
        });
    } catch (error) {
        console.error('Get applications error:', error);
        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

module.exports = router;