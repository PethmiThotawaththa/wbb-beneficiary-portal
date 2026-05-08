CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    nic VARCHAR(12) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    phone_number VARCHAR(15),
    address TEXT,
    date_of_birth DATE,
    gender VARCHAR(10),
    role VARCHAR(50) DEFAULT 'beneficiary',
    is_verified BOOLEAN DEFAULT FALSE,
    refresh_token TEXT,
    reset_password_token VARCHAR(255),
    reset_password_expires TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
