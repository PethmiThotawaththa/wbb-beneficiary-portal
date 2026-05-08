const pool = require('../config/database');
const bcrypt = require('bcryptjs');

class User {
    static async create(userData) {
        const { 
            nic, email, password, full_name, phone_number, 
            date_of_birth, gender, address 
        } = userData;
        
        const password_hash = await bcrypt.hash(password, 10);
        
        const query = `
            INSERT INTO users (nic, email, password_hash, full_name, phone_number, date_of_birth, gender, address)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id, user_id, nic, email, full_name, phone_number, role, is_verified, created_at
        `;
        
        const values = [nic, email, password_hash, full_name, phone_number, date_of_birth, gender, address];
        const result = await pool.query(query, values);
        return result.rows[0];
    }

    static async findByEmail(email) {
        const query = 'SELECT * FROM users WHERE email = $1 AND is_active = true';
        const result = await pool.query(query, [email]);
        return result.rows[0];
    }

    static async findByNIC(nic) {
        const query = 'SELECT * FROM users WHERE nic = $1 AND is_active = true';
        const result = await pool.query(query, [nic]);
        return result.rows[0];
    }

    static async findById(id) {
        const query = `
            SELECT id, user_id, nic, email, full_name, phone_number, address, 
                   date_of_birth, gender, role, is_verified, is_active, 
                   profile_image, created_at, last_login
            FROM users 
            WHERE id = $1 AND is_active = true
        `;
        const result = await pool.query(query, [id]);
        return result.rows[0];
    }

    static async updateRefreshToken(userId, refreshToken) {
        const query = 'UPDATE users SET refresh_token = $1 WHERE id = $2';
        await pool.query(query, [refreshToken, userId]);
    }

    static async updateLastLogin(userId) {
        const query = 'UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = $1';
        await pool.query(query, [userId]);
    }

    static async incrementLoginAttempts(userId) {
        const query = `
            UPDATE users 
            SET login_attempts = login_attempts + 1,
                locked_until = CASE 
                    WHEN login_attempts + 1 >= 5 THEN NOW() + INTERVAL '30 minutes'
                    ELSE NULL
                END
            WHERE id = $1
            RETURNING locked_until
        `;
        const result = await pool.query(query, [userId]);
        return result.rows[0];
    }

    static async resetLoginAttempts(userId) {
        const query = 'UPDATE users SET login_attempts = 0, locked_until = NULL WHERE id = $1';
        await pool.query(query, [userId]);
    }

    static async isAccountLocked(userId) {
        const query = 'SELECT locked_until FROM users WHERE id = $1';
        const result = await pool.query(query, [userId]);
        if (result.rows[0]?.locked_until) {
            return new Date(result.rows[0].locked_until) > new Date();
        }
        return false;
    }

    static async setResetToken(email, token, expires) {
        const query = 'UPDATE users SET reset_password_token = $1, reset_password_expires = $2 WHERE email = $3';
        await pool.query(query, [token, expires, email]);
    }

    static async findByResetToken(token) {
        const query = `
            SELECT * FROM users 
            WHERE reset_password_token = $1 
            AND reset_password_expires > NOW() 
            AND is_active = true
        `;
        const result = await pool.query(query, [token]);
        return result.rows[0];
    }

    static async updatePassword(userId, newPassword) {
        const password_hash = await bcrypt.hash(newPassword, 10);
        const query = `
            UPDATE users 
            SET password_hash = $1, 
                reset_password_token = NULL, 
                reset_password_expires = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
        `;
        await pool.query(query, [password_hash, userId]);
    }

    static async updateProfile(userId, updateData) {
        const { phone_number, address, profile_image } = updateData;
        const query = `
            UPDATE users 
            SET phone_number = COALESCE($1, phone_number),
                address = COALESCE($2, address),
                profile_image = COALESCE($3, profile_image),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $4
            RETURNING id, nic, email, full_name, phone_number, address, profile_image
        `;
        const result = await pool.query(query, [phone_number, address, profile_image, userId]);
        return result.rows[0];
    }

    static async verifyPassword(plainPassword, hashedPassword) {
        return await bcrypt.compare(plainPassword, hashedPassword);
    }

    static async getAllUsers(filters = {}) {
        let query = `
            SELECT id, user_id, nic, email, full_name, phone_number, 
                   role, is_verified, is_active, created_at, last_login
            FROM users 
            WHERE 1=1
        `;
        const values = [];
        let valueIndex = 1;

        if (filters.role) {
            query += ` AND role = $${valueIndex}`;
            values.push(filters.role);
            valueIndex++;
        }

        if (filters.is_active !== undefined) {
            query += ` AND is_active = $${valueIndex}`;
            values.push(filters.is_active);
            valueIndex++;
        }

        query += ` ORDER BY created_at DESC LIMIT $${valueIndex} OFFSET $${valueIndex + 1}`;
        values.push(filters.limit || 50, filters.offset || 0);

        const result = await pool.query(query, values);
        return result.rows;
    }
}

module.exports = User;