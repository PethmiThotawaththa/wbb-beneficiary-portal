const pool = require('../config/database');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const generateAccessToken = (user) => {
    return jwt.sign({ id: user.id, email: user.email, nic: user.nic, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
};

const generateRefreshToken = (user) => {
    return jwt.sign({ id: user.id }, process.env.JWT_REFRESH_SECRET, { expiresIn: '30d' });
};

const register = async (req, res) => {
    try {
        const { nic, email, password, full_name, phone_number, date_of_birth, gender, address } = req.body;
        if (!nic || !email || !password || !full_name) {
            return res.status(400).json({ success: false, message: 'Please provide all required fields' });
        }
        const existingUser = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        if (existingUser.rows.length > 0) {
            return res.status(400).json({ success: false, message: 'User already exists with this email' });
        }
        const existingNIC = await pool.query('SELECT * FROM users WHERE nic = $1', [nic]);
        if (existingNIC.rows.length > 0) {
            return res.status(400).json({ success: false, message: 'User already exists with this NIC' });
        }
        const password_hash = await bcrypt.hash(password, 10);
        const query = `INSERT INTO users (nic, email, password_hash, full_name, phone_number, date_of_birth, gender, address) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, nic, email, full_name, phone_number, role, is_verified`;
        const values = [nic, email, password_hash, full_name, phone_number, date_of_birth, gender, address];
        const result = await pool.query(query, values);
        const newUser = result.rows[0];
        const accessToken = generateAccessToken(newUser);
        const refreshToken = generateRefreshToken(newUser);
        await pool.query('UPDATE users SET refresh_token = $1 WHERE id = $2', [refreshToken, newUser.id]);
        res.status(201).json({ success: true, message: 'Registration successful', token: { accessToken, refreshToken }, user: newUser });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, message: 'Server error during registration' });
    }
};

const login = async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ success: false, message: 'Please provide email/nic and password' });
        }
        const userQuery = username.includes('@') ? 'SELECT * FROM users WHERE email = $1' : 'SELECT * FROM users WHERE nic = $1';
        const result = await pool.query(userQuery, [username]);
        const user = result.rows[0];
        if (!user) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        const isValidPassword = await bcrypt.compare(password, user.password_hash);
        if (!isValidPassword) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        const accessToken = generateAccessToken(user);
        const refreshToken = generateRefreshToken(user);
        await pool.query('UPDATE users SET refresh_token = $1 WHERE id = $2', [refreshToken, user.id]);
        const { password_hash, refresh_token, ...userWithoutPassword } = user;
        res.json({ success: true, message: 'Login successful', token: { accessToken, refreshToken }, user: userWithoutPassword });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, message: 'Server error during login' });
    }
};

const refreshToken = async (req, res) => {
    try {
        const { refreshToken } = req.body;
        if (!refreshToken) {
            return res.status(401).json({ success: false, message: 'Refresh token required' });
        }
        const decoded = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
        const result = await pool.query('SELECT * FROM users WHERE id = $1', [decoded.id]);
        const user = result.rows[0];
        if (!user || user.refresh_token !== refreshToken) {
            return res.status(403).json({ success: false, message: 'Invalid refresh token' });
        }
        const newAccessToken = generateAccessToken(user);
        res.json({ success: true, accessToken: newAccessToken });
    } catch (error) {
        res.status(403).json({ success: false, message: 'Invalid or expired refresh token' });
    }
};

const forgotPassword = async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) {
            return res.status(400).json({ success: false, message: 'Please provide email address' });
        }
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        const user = result.rows[0];
        if (!user) {
            return res.json({ success: true, message: 'If your email is registered, you will receive a reset link' });
        }
        const resetToken = jwt.sign({ id: user.id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '1h' });
        const expiresAt = new Date(Date.now() + 3600000);
        await pool.query('UPDATE users SET reset_password_token = $1, reset_password_expires = $2 WHERE email = $3', [resetToken, expiresAt, email]);
        res.json({ success: true, message: 'Password reset instructions sent to your email', resetToken: resetToken });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
};

const resetPassword = async (req, res) => {
    try {
        const { token, newPassword } = req.body;
        if (!token || !newPassword) {
            return res.status(400).json({ success: false, message: 'Token and new password required' });
        }
        if (newPassword.length < 6) {
            return res.status(400).json({ success: false, message: 'Password must be at least 6 characters' });
        }
        let decoded;
        try {
            decoded = jwt.verify(token, process.env.JWT_SECRET);
        } catch (err) {
            return res.status(400).json({ success: false, message: 'Invalid or expired token' });
        }
        const result = await pool.query('SELECT * FROM users WHERE reset_password_token = $1 AND reset_password_expires > NOW()', [token]);
        const user = result.rows[0];
        if (!user || user.id !== decoded.id) {
            return res.status(400).json({ success: false, message: 'Invalid or expired reset token' });
        }
        const password_hash = await bcrypt.hash(newPassword, 10);
        await pool.query('UPDATE users SET password_hash = $1, reset_password_token = NULL, reset_password_expires = NULL WHERE id = $2', [password_hash, user.id]);
        res.json({ success: true, message: 'Password reset successful' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
};

const logout = async (req, res) => {
    try {
        await pool.query('UPDATE users SET refresh_token = NULL WHERE id = $1', [req.user.id]);
        res.json({ success: true, message: 'Logged out successfully' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
};

module.exports = { register, login, refreshToken, forgotPassword, resetPassword, logout };
