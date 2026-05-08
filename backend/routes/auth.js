const express = require('express');
const router = express.Router();
const {
    register,
    login,
    refreshToken,
    forgotPassword,
    resetPassword,
    logout
} = require('../controllers/authController');
const { protect } = require('../middleware/auth');

// Public routes
router.post('/register', register);
router.post('/login', login);
router.post('/refresh-token', refreshToken);
router.post('/forgot-password', forgotPassword);
router.post('/reset-password', resetPassword);

// Private routes
router.post('/logout', protect, logout);

module.exports = router;